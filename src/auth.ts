/**
 * Password-gated OAuth provider for MCP.
 *
 * Implements a self-contained OAuth 2.1 flow:
 * - Claude connects -> gets 401 with metadata pointer
 * - Claude discovers /.well-known/oauth-protected-resource
 * - Claude registers via /oauth/register (DCR)
 * - Claude redirects user to /oauth/authorize
 * - User sees a password page, enters MCP_AUTH_TOKEN
 * - Claude exchanges code for access token via /oauth/token
 * - All subsequent requests carry Bearer token
 *
 * No external identity provider needed.
 */

import { randomUUID, randomBytes, createHash, timingSafeEqual } from "crypto";
import { readFile, writeFile, mkdir, chmod } from "fs/promises";
import { dirname } from "path";
import type { Hono } from "hono";

interface PendingAuth {
    clientId: string;
    redirectUri: string;
    codeChallenge: string;
    codeChallengeMethod: string;
    state: string;
    code: string;
    createdAt: number;
}

interface TokenRecord {
    accessToken: string;
    refreshToken: string;
    clientId: string;
    expiresAt: number;
    refreshExpiresAt: number;
    // Set when this refresh token has been rotated. The token stays valid for a
    // short grace window afterwards so concurrent clients that still hold it can
    // replay the rotation instead of being knocked into a full re-auth.
    supersededAt?: number;
    // The refresh token minted by that rotation, used for idempotent replay.
    successorRefreshToken?: string;
}

interface RegisteredClient {
    clientId: string;
    clientSecret?: string;
    tokenEndpointAuthMethod: "client_secret_post" | "none";
    redirectUris: string[];
    clientName?: string;
    createdAt?: number;
}

const DEFAULT_TOKEN_HOURS = 1;
const DEFAULT_REFRESH_DAYS = 14;
const DEFAULT_REFRESH_GRACE_SECONDS = 60;
const MAX_FAILED_BEFORE_LOCKOUT = 5;

// Read a non-negative numeric env var, falling back to `def` when unset or invalid.
function numEnv(name: string, def: number): number {
    const raw = process.env[name];
    if (raw === undefined) return def;
    const n = Number(raw);
    return Number.isFinite(n) && n >= 0 ? n : def;
}
const BASE_LOCKOUT_MS = 5 * 1000; // 5 seconds, doubles each lockout
const MAX_CLIENTS = 100;
const MAX_PENDING = 100;
const PENDING_TTL_MS = 10 * 60 * 1000; // 10 minutes

export interface AuthHandle {
    validateToken: (auth: string | undefined) => boolean;
    saveTokens: () => Promise<void>;
    loadTokens: () => Promise<boolean>;
    cleanup: () => void;
}

export interface MountAuthOptions {
    /** Path the MCP endpoint is mounted at; the OAuth `resource` must include it. Default "/mcp". */
    mcpPath?: string;
    /** Access-token lifetime in ms. Overrides MCP_TOKEN_HOURS. */
    tokenTtlMs?: number;
    /** Refresh-token lifetime in ms. Overrides MCP_REFRESH_DAYS. */
    refreshExpiryMs?: number;
    /** Grace window in ms during which a rotated refresh token is still honored. Overrides MCP_REFRESH_GRACE_SECONDS. */
    refreshGraceMs?: number;
}

export function mountPasswordAuth(app: Hono, baseUrl: string, password: string, persistPath?: string, options: MountAuthOptions = {}): AuthHandle {
    const mcpPath = options.mcpPath ?? "/mcp";
    // RFC 9728: the resource identifier must match the connector URL exactly,
    // including the /mcp path — a bare origin makes strict clients reject the
    // metadata and fall back to non-persistent auth.
    const resourceUrl = baseUrl.replace(/\/+$/, "") + mcpPath;
    const TOKEN_EXPIRY_MS = options.tokenTtlMs ?? numEnv("MCP_TOKEN_HOURS", DEFAULT_TOKEN_HOURS) * 3600 * 1000;
    const REFRESH_EXPIRY_MS = options.refreshExpiryMs ?? numEnv("MCP_REFRESH_DAYS", DEFAULT_REFRESH_DAYS) * 24 * 3600 * 1000;
    const REFRESH_GRACE_MS = options.refreshGraceMs ?? numEnv("MCP_REFRESH_GRACE_SECONDS", DEFAULT_REFRESH_GRACE_SECONDS) * 1000;

    const pendingAuths = new Map<string, PendingAuth>();
    const csrfTokens = new Map<string, string>(); // code -> csrf token
    const tokens = new Map<string, TokenRecord>();
    const refreshTokens = new Map<string, TokenRecord>();
    const clients = new Map<string, RegisteredClient>();

    // Cleanup expired pending auths and CSRF tokens
    function cleanupPending() {
        const now = Date.now();
        for (const [code, pending] of pendingAuths) {
            if (now - pending.createdAt > PENDING_TTL_MS) {
                pendingAuths.delete(code);
                csrfTokens.delete(code);
            }
        }
    }

    // Rate limiting: exponential backoff, never resets until success
    let failedAttempts = 0;
    let lockoutCount = 0;
    let lockedUntil = 0;

    // Persist clients + tokens. Called on every state change (not just the
    // periodic save): a restart or Fly suspend right after registration or
    // token issuance must not lose the new state.
    async function persist(): Promise<void> {
        if (!persistPath) return;
        try {
            await mkdir(dirname(persistPath), { recursive: true });
            const now = Date.now();
            const activeTokens = [...tokens.entries()].filter(([, r]) => r.expiresAt > now);
            const activeRefresh = [...refreshTokens.entries()].filter(([, r]) => r.refreshExpiresAt > now);
            const data = JSON.stringify({
                tokens: Object.fromEntries(activeTokens),
                refreshTokens: Object.fromEntries(activeRefresh),
                clients: Object.fromEntries(clients),
            });
            await writeFile(persistPath, data, { encoding: "utf-8", mode: 0o600 });
            await chmod(persistPath, 0o600);
        } catch (err) {
            console.error("Failed to save auth tokens:", err);
        }
    }

    // HTTPS warning
    if (!baseUrl.startsWith("https://") && !baseUrl.includes("localhost")) {
        console.warn("WARNING: BASE_URL is not HTTPS. OAuth tokens will be sent in cleartext. Use a tunnel (cloudflared, tailscale, ngrok) to provide TLS.");
    }

    // --- Discovery endpoints ---

    app.get("/.well-known/oauth-protected-resource", (c) => {
        return c.json({
            resource: resourceUrl,
            authorization_servers: [baseUrl],
            scopes_supported: ["mcp", "offline_access"],
        });
    });

    app.get("/.well-known/oauth-authorization-server", (c) => {
        return c.json({
            issuer: baseUrl,
            authorization_endpoint: `${baseUrl}/oauth/authorize`,
            token_endpoint: `${baseUrl}/oauth/token`,
            registration_endpoint: `${baseUrl}/oauth/register`,
            response_types_supported: ["code"],
            grant_types_supported: ["authorization_code", "refresh_token"],
            code_challenge_methods_supported: ["S256"],
            token_endpoint_auth_methods_supported: ["client_secret_post", "none"],
            // offline_access must be advertised or Claude never requests/keeps a
            // refresh token, forcing a full re-auth on every access-token expiry.
            scopes_supported: ["mcp", "offline_access"],
        });
    });

    // --- Dynamic Client Registration (RFC 7591) ---

    app.post("/oauth/register", async (c) => {
        if (clients.size >= MAX_CLIENTS) {
            // Evict the oldest client with no live tokens to make room; only
            // reject when every slot is held by a client with active tokens.
            const activeClientIds = new Set<string>();
            for (const r of tokens.values()) activeClientIds.add(r.clientId);
            for (const r of refreshTokens.values()) activeClientIds.add(r.clientId);
            let oldest: RegisteredClient | undefined;
            for (const client of clients.values()) {
                if (activeClientIds.has(client.clientId)) continue;
                if (!oldest || (client.createdAt ?? 0) < (oldest.createdAt ?? 0)) oldest = client;
            }
            if (!oldest) {
                return c.json({ error: "too_many_clients" }, 429);
            }
            clients.delete(oldest.clientId);
        }
        const body = await c.req.json();

        // Validate redirect_uris
        const redirectUris = Array.isArray(body.redirect_uris) ? body.redirect_uris.slice(0, 5) : [];
        if (redirectUris.length === 0) {
            return c.json({ error: "invalid_client_metadata", error_description: "redirect_uris required" }, 400);
        }
        const safeUri = (u: any) => {
            if (typeof u !== "string" || u.length > 2048) return false;
            const lower = u.toLowerCase();
            return !lower.startsWith("javascript:") && !lower.startsWith("data:") && !lower.startsWith("file:");
        };
        if (redirectUris.some((u: any) => !safeUri(u))) {
            return c.json({ error: "invalid_client_metadata", error_description: "invalid redirect_uri" }, 400);
        }

        const clientId = randomUUID();
        // Honor the client's requested auth method (RFC 7591 §2). Only
        // "client_secret_post" and "none" are advertised as supported, so
        // anything else falls back to the confidential-client default rather
        // than silently registering a method we don't understand.
        const tokenEndpointAuthMethod: "client_secret_post" | "none" =
            body.token_endpoint_auth_method === "none" ? "none" : "client_secret_post";
        const clientSecret = tokenEndpointAuthMethod === "none" ? undefined : randomBytes(32).toString("hex");
        const clientName = typeof body.client_name === "string" ? body.client_name.slice(0, 256) : undefined;

        const client: RegisteredClient = {
            clientId,
            clientSecret,
            tokenEndpointAuthMethod,
            redirectUris,
            clientName,
            createdAt: Date.now(),
        };
        clients.set(clientId, client);
        await persist();

        console.log(
            `Auth: registered client_id=${clientId} redirect_uris=${JSON.stringify(redirectUris)} ` +
            `requested_auth_method=${JSON.stringify(body.token_endpoint_auth_method ?? "(unspecified)")} (responding with ${tokenEndpointAuthMethod})`
        );

        return c.json({
            client_id: clientId,
            ...(clientSecret ? { client_secret: clientSecret } : {}),
            redirect_uris: client.redirectUris,
            client_name: client.clientName,
            token_endpoint_auth_method: tokenEndpointAuthMethod,
        }, 201);
    });

    // --- Authorization endpoint ---

    app.get("/oauth/authorize", (c) => {
        const clientId = c.req.query("client_id") ?? "";
        const redirectUri = c.req.query("redirect_uri") ?? "";
        const codeChallenge = c.req.query("code_challenge") ?? "";
        const codeChallengeMethod = c.req.query("code_challenge_method") ?? "S256";
        const state = c.req.query("state") ?? "";

        // Validate redirect URI against registered client
        const client = clients.get(clientId);
        if (!client) {
            console.warn(`Auth: /oauth/authorize unknown client_id=${JSON.stringify(clientId)}`);
            return c.text("Unknown client", 400);
        }
        if (!client.redirectUris.includes(redirectUri)) {
            console.warn(
                `Auth: /oauth/authorize redirect_uri mismatch. received=${JSON.stringify(redirectUri)} ` +
                `registered=${JSON.stringify(client.redirectUris)}`
            );
            return c.text("Invalid redirect URI", 400);
        }

        // Require S256 PKCE
        if (codeChallengeMethod !== "S256" || !codeChallenge) {
            console.warn(`Auth: /oauth/authorize missing/unsupported PKCE. method=${JSON.stringify(codeChallengeMethod)} challenge_present=${!!codeChallenge}`);
            return c.text("PKCE with S256 is required", 400);
        }

        cleanupPending();
        if (pendingAuths.size >= MAX_PENDING) {
            return c.text("Too many pending authorizations", 429);
        }

        const code = randomBytes(32).toString("hex");
        pendingAuths.set(code, {
            clientId,
            redirectUri,
            codeChallenge,
            codeChallengeMethod,
            state,
            code,
            createdAt: Date.now(),
        });

        console.log(`Auth: /oauth/authorize accepted client_id=${clientId} redirect_uri=${JSON.stringify(redirectUri)}`);

        const csrf = randomBytes(32).toString("hex");
        csrfTokens.set(code, csrf);
        return c.html(renderPasswordPage(code, csrf));
    });

    // --- Approval handler ---

    app.post("/oauth/approve", async (c) => {
        const body = await c.req.parseBody();
        const code = body["code"] as string;
        const submittedCsrf = body["csrf"] as string;
        const submittedPassword = body["password"] as string;

        const pending = pendingAuths.get(code);
        const expectedCsrf = csrfTokens.get(code);
        if (!pending || !expectedCsrf) {
            return c.html("<p>Invalid or expired authorization request.</p>", 400);
        }

        // Validate CSRF token
        const csrfA = Buffer.from(submittedCsrf ?? "");
        const csrfB = Buffer.from(expectedCsrf);
        if (csrfA.length !== csrfB.length || !timingSafeEqual(csrfA, csrfB)) {
            return c.html("<p>Invalid request.</p>", 403);
        }

        // Rate limiting: check lockout
        if (Date.now() < lockedUntil) {
            const waitSec = Math.ceil((lockedUntil - Date.now()) / 1000);
            console.warn(`Auth: locked out, ${waitSec}s remaining`);
            const newCsrf = randomBytes(32).toString("hex");
            csrfTokens.set(code, newCsrf);
            return c.html(renderPasswordPage(code, newCsrf, `Too many attempts. Try again in ${waitSec} seconds.`), 429);
        }

        const a = Buffer.from(submittedPassword);
        const b = Buffer.from(password);
        if (a.length !== b.length || !timingSafeEqual(a, b)) {
            failedAttempts++;
            console.warn(`Auth: failed attempt ${failedAttempts} total`);

            // Rotate CSRF token on each failed attempt
            const newCsrf = randomBytes(32).toString("hex");
            csrfTokens.set(code, newCsrf);

            if (failedAttempts >= MAX_FAILED_BEFORE_LOCKOUT) {
                lockoutCount = Math.min(lockoutCount + 1, 10);
                const lockoutMs = BASE_LOCKOUT_MS * Math.pow(2, lockoutCount - 1);
                lockedUntil = Date.now() + lockoutMs;
                console.warn(`Auth: lockout #${lockoutCount}, ${lockoutMs / 1000}s`);
                return c.html(renderPasswordPage(code, newCsrf, `Too many attempts. Try again in ${Math.ceil(lockoutMs / 1000)} seconds.`), 429);
            }

            return c.html(renderPasswordPage(code, newCsrf, "Wrong password."), 401);
        }

        // Password correct — reset everything
        failedAttempts = 0;
        lockoutCount = 0;
        lockedUntil = 0;
        csrfTokens.delete(code);
        console.log("Auth: password accepted, issuing authorization code.");

        const url = new URL(pending.redirectUri);
        url.searchParams.set("code", code);
        if (pending.state) url.searchParams.set("state", pending.state);
        const redirectUrl = url.toString();

        return c.redirect(redirectUrl);
    });

    // --- Token endpoint ---

    app.post("/oauth/token", async (c) => {
        const body = await c.req.parseBody();
        const grantType = body["grant_type"] as string;
        console.log(`Auth: /oauth/token request grant_type=${JSON.stringify(grantType)}`);

        if (grantType === "authorization_code") {
            const code = body["code"] as string;
            const clientId = body["client_id"] as string;
            const codeVerifier = body["code_verifier"] as string;
            const redirectUri = body["redirect_uri"] as string;

            const pending = pendingAuths.get(code);
            if (!pending || Date.now() - pending.createdAt > PENDING_TTL_MS) {
                console.warn(
                    `Auth: /oauth/token invalid_grant. code_known=${!!pending} ` +
                    `expired=${pending ? Date.now() - pending.createdAt > PENDING_TTL_MS : "n/a"}`
                );
                if (pending) pendingAuths.delete(code);
                return c.json({ error: "invalid_grant" }, 400);
            }

            // Verify client_id matches the original request
            if (clientId !== pending.clientId) {
                console.warn(
                    `Auth: /oauth/token client_id mismatch. received=${JSON.stringify(clientId)} expected=${JSON.stringify(pending.clientId)}`
                );
                return c.json({ error: "invalid_grant", error_description: "client_id mismatch" }, 400);
            }

            // Verify redirect_uri matches the original request
            if (redirectUri !== pending.redirectUri) {
                console.warn(
                    `Auth: /oauth/token redirect_uri mismatch. received=${JSON.stringify(redirectUri)} expected=${JSON.stringify(pending.redirectUri)}`
                );
                return c.json({ error: "invalid_grant", error_description: "redirect_uri mismatch" }, 400);
            }

            // Verify PKCE
            if (pending.codeChallengeMethod === "S256") {
                const expected = createHash("sha256")
                    .update(codeVerifier)
                    .digest("base64url");
                if (expected !== pending.codeChallenge) {
                    console.warn("Auth: /oauth/token PKCE verification failed");
                    return c.json({ error: "invalid_grant", error_description: "PKCE verification failed" }, 400);
                }
            }

            pendingAuths.delete(code);
            console.log(`Auth: /oauth/token issuing access token client_id=${pending.clientId}`);

            const accessToken = randomBytes(32).toString("hex");
            const refreshToken = randomBytes(32).toString("hex");
            const record: TokenRecord = {
                accessToken,
                refreshToken,
                clientId: pending.clientId,
                expiresAt: Date.now() + TOKEN_EXPIRY_MS,
                refreshExpiresAt: Date.now() + REFRESH_EXPIRY_MS,
            };
            tokens.set(accessToken, record);
            refreshTokens.set(refreshToken, record);
            await persist();

            return c.json({
                access_token: accessToken,
                token_type: "Bearer",
                expires_in: TOKEN_EXPIRY_MS / 1000,
                refresh_token: refreshToken,
            });
        }

        if (grantType === "refresh_token") {
            const refreshToken = body["refresh_token"] as string;
            const old = refreshTokens.get(refreshToken);
            if (!old) {
                console.warn("Auth: /oauth/token refresh_token unknown");
                return c.json({ error: "invalid_grant" }, 400);
            }

            // Check refresh token expiry
            if (Date.now() > old.refreshExpiresAt) {
                tokens.delete(old.accessToken);
                refreshTokens.delete(refreshToken);
                console.log("Auth: refresh token expired, user must re-authenticate.");
                return c.json({ error: "invalid_grant", error_description: "Refresh token expired" }, 400);
            }

            // Already rotated once. Claude web/desktop/mobile share a single
            // connector credential and can refresh near-simultaneously; strict
            // rotation (delete-on-use) would make the first refresh invalidate
            // the token the others still hold, logging them all out at once.
            // Within the grace window, replay the same successor pair so those
            // concurrent refreshes converge instead of racing. Reuse after the
            // window has elapsed is treated as a stale/leaked token and rejected.
            if (old.supersededAt !== undefined) {
                const successor = old.successorRefreshToken ? refreshTokens.get(old.successorRefreshToken) : undefined;
                if (successor && Date.now() - old.supersededAt <= REFRESH_GRACE_MS) {
                    console.log("Auth: /oauth/token refresh replayed within grace window.");
                    return c.json({
                        access_token: successor.accessToken,
                        token_type: "Bearer",
                        expires_in: Math.max(0, Math.floor((successor.expiresAt - Date.now()) / 1000)),
                        refresh_token: successor.refreshToken,
                    });
                }
                console.warn("Auth: /oauth/token refresh_token reused after grace window");
                return c.json({ error: "invalid_grant" }, 400);
            }

            // First use: rotate. Keep the old refresh token (marked superseded)
            // for the grace window rather than deleting it now, and leave the old
            // access token to expire on its own so an in-flight request isn't cut
            // off. The periodic reaper (cleanup) drops both once they lapse.
            const accessToken = randomBytes(32).toString("hex");
            const newRefreshToken = randomBytes(32).toString("hex");
            const record: TokenRecord = {
                accessToken,
                refreshToken: newRefreshToken,
                clientId: old.clientId,
                expiresAt: Date.now() + TOKEN_EXPIRY_MS,
                refreshExpiresAt: old.refreshExpiresAt, // keep original expiry (no sliding)
            };
            tokens.set(accessToken, record);
            refreshTokens.set(newRefreshToken, record);

            old.supersededAt = Date.now();
            old.successorRefreshToken = newRefreshToken;
            await persist();

            return c.json({
                access_token: accessToken,
                token_type: "Bearer",
                expires_in: TOKEN_EXPIRY_MS / 1000,
                refresh_token: newRefreshToken,
            });
        }

        console.warn(`Auth: /oauth/token unsupported_grant_type=${JSON.stringify(grantType)}`);
        return c.json({ error: "unsupported_grant_type" }, 400);
    });

    return {
        validateToken(authHeader: string | undefined): boolean {
            if (!authHeader?.startsWith("Bearer ")) return false;
            const token = authHeader.slice(7);
            const record = tokens.get(token);
            if (!record) return false;
            if (Date.now() > record.expiresAt) {
                tokens.delete(token);
                return false;
            }
            return true;
        },

        async saveTokens(): Promise<void> {
            await persist();
        },

        cleanup(): void {
            const now = Date.now();
            for (const [k, r] of tokens) { if (r.expiresAt <= now) tokens.delete(k); }
            for (const [k, r] of refreshTokens) {
                if (r.refreshExpiresAt <= now) { refreshTokens.delete(k); continue; }
                // Drop rotated (superseded) refresh tokens once the grace window
                // has elapsed; their successors carry the live session forward.
                if (r.supersededAt !== undefined && now - r.supersededAt > REFRESH_GRACE_MS) refreshTokens.delete(k);
            }
            // Registered clients are NOT evicted here: AI clients cache their
            // client_id indefinitely and retry it after token expiry, so
            // dropping a registration means "Unknown client" until the user
            // deletes and re-adds the connector (issue #13). The clients map
            // is bounded at registration time instead.
        },

        async loadTokens(): Promise<boolean> {
            if (!persistPath) return false;
            try {
                const raw = await readFile(persistPath, "utf-8");
                const data = JSON.parse(raw);
                const now = Date.now();
                for (const [k, v] of Object.entries(data.tokens ?? {})) {
                    const record = v as TokenRecord;
                    if (record.accessToken && record.refreshToken && record.expiresAt > now) tokens.set(k, record);
                }
                for (const [k, v] of Object.entries(data.refreshTokens ?? {})) {
                    const record = v as TokenRecord;
                    if (record.accessToken && record.refreshToken && record.refreshExpiresAt > now) refreshTokens.set(k, record);
                }
                for (const [k, v] of Object.entries(data.clients ?? {})) {
                    const client = v as RegisteredClient;
                    if (client.clientId && client.redirectUris) clients.set(k, client);
                }
                console.log(`Auth tokens loaded from disk (${tokens.size} sessions).`);
                return tokens.size > 0;
            } catch {
                return false;
            }
        },
    };
}

function renderPasswordPage(code: string, csrf: string, error?: string): string {
    return `<!DOCTYPE html>
<html><head><title>Obsidian Sync MCP - Authorize</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<style>
  body { font-family: system-ui; max-width: 400px; margin: 80px auto; padding: 0 20px; }
  h1 { font-size: 1.3em; }
  input[type=password] { width: 100%; padding: 10px; margin: 10px 0; box-sizing: border-box; font-size: 1em; }
  button { padding: 10px 20px; font-size: 1em; cursor: pointer; }
  .error { color: red; }
</style></head>
<body>
  <h1>Obsidian Sync MCP</h1>
  ${error ? `<p class="error">${error.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")}</p>` : "<p>Enter the server password to authorize access to your vault.</p>"}
  <form method="POST" action="/oauth/approve" autocomplete="on">
    <input type="hidden" name="code" value="${code.replace(/&/g, "&amp;").replace(/"/g, "&quot;")}">
    <input type="hidden" name="csrf" value="${csrf.replace(/&/g, "&amp;").replace(/"/g, "&quot;")}">
    <input type="text" name="username" id="username" value="obsidian-sync-mcp" autocomplete="username" style="position:absolute;opacity:0;width:1px;height:1px;pointer-events:none">
    <input type="password" name="password" id="password" placeholder="Password" autocomplete="current-password" autofocus required>
    <br><button type="submit">Authorize</button>
  </form>
</body></html>`;
}
