import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { Hono } from "hono";
import { createHash, randomBytes } from "crypto";
import { mountPasswordAuth, type MountAuthOptions } from "./auth.js";

const delay = (ms: number) => new Promise((r) => setTimeout(r, ms));

function setup(password = "test-password", options?: MountAuthOptions) {
    const app = new Hono();
    const baseUrl = "https://example.com";
    const auth = mountPasswordAuth(app, baseUrl, password, undefined, options);
    return { app, baseUrl, validateToken: auth.validateToken, cleanup: auth.cleanup };
}

function generatePKCE() {
    const verifier = randomBytes(32).toString("base64url");
    const challenge = createHash("sha256").update(verifier).digest("base64url");
    return { verifier, challenge };
}

async function registerClient(app: Hono, redirectUri = "https://app.example.com/callback") {
    const resp = await app.request("/oauth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ client_name: "test", redirect_uris: [redirectUri] }),
    });
    return (await resp.json()) as { client_id: string; client_secret: string };
}

function extractHiddenFields(html: string): Record<string, string> {
    const fields: Record<string, string> = {};
    const re = /name="(\w+)"\s+value="([^"]*)"/g;
    let m;
    while ((m = re.exec(html)) !== null) {
        fields[m[1]] = m[2];
    }
    return fields;
}

async function getAuthorizePage(
    app: Hono,
    clientId: string,
    challenge: string,
    redirectUri = "https://app.example.com/callback",
) {
    const params = new URLSearchParams({
        client_id: clientId,
        redirect_uri: redirectUri,
        code_challenge: challenge,
        code_challenge_method: "S256",
        state: "test-state",
        response_type: "code",
    });
    const resp = await app.request(`/oauth/authorize?${params}`);
    const html = await resp.text();
    return { resp, html, fields: extractHiddenFields(html) };
}

async function submitPassword(app: Hono, code: string, csrf: string, password: string) {
    return app.request("/oauth/approve", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ code, csrf, password }).toString(),
    });
}

async function completeOAuthFlow(app: Hono, password: string) {
    const pkce = generatePKCE();
    const client = await registerClient(app);
    const { fields } = await getAuthorizePage(app, client.client_id, pkce.challenge);
    const approveResp = await submitPassword(app, fields.code, fields.csrf, password);
    assert.equal(approveResp.status, 302, "approve should redirect");
    const location = approveResp.headers.get("location")!;
    const authCode = new URL(location).searchParams.get("code")!;

    const tokenResp = await app.request("/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
            grant_type: "authorization_code",
            code: authCode,
            client_id: client.client_id,
            code_verifier: pkce.verifier,
            redirect_uri: "https://app.example.com/callback",
        }).toString(),
    });
    return (await tokenResp.json()) as {
        access_token: string;
        refresh_token: string;
        expires_in: number;
    };
}

// --- Tests ---

describe("OAuth Discovery", () => {
    it("serves protected resource metadata", async () => {
        const { app, baseUrl } = setup();
        const resp = await app.request("/.well-known/oauth-protected-resource");
        const body = (await resp.json()) as any;
        // resource must include the /mcp path so strict clients accept it (RFC 9728)
        assert.equal(body.resource, `${baseUrl}/mcp`);
        assert.deepEqual(body.authorization_servers, [baseUrl]);
        assert.ok(body.scopes_supported.includes("offline_access"), "must advertise offline_access");
    });

    it("serves authorization server metadata with S256", async () => {
        const { app, baseUrl } = setup();
        const resp = await app.request("/.well-known/oauth-authorization-server");
        const body = (await resp.json()) as any;
        assert.deepEqual(body.code_challenge_methods_supported, ["S256"]);
        assert.equal(body.token_endpoint, `${baseUrl}/oauth/token`);
        assert.equal(body.registration_endpoint, `${baseUrl}/oauth/register`);
        // Without offline_access advertised, Claude never keeps a refresh token
        assert.ok(body.scopes_supported.includes("offline_access"), "must advertise offline_access");
    });
});

describe("Dynamic Client Registration", () => {
    it("returns 201 with client_id and client_secret", async () => {
        const { app } = setup();
        const resp = await app.request("/oauth/register", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ client_name: "test", redirect_uris: ["https://x.com/cb"] }),
        });
        assert.equal(resp.status, 201);
        const body = (await resp.json()) as any;
        assert.ok(body.client_id);
        assert.ok(body.client_secret);
        assert.deepEqual(body.redirect_uris, ["https://x.com/cb"]);
        assert.equal(body.token_endpoint_auth_method, "client_secret_post");
    });

    it("honors token_endpoint_auth_method: none — no client_secret issued", async () => {
        const { app } = setup();
        const resp = await app.request("/oauth/register", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                client_name: "test",
                redirect_uris: ["https://x.com/cb"],
                token_endpoint_auth_method: "none",
            }),
        });
        assert.equal(resp.status, 201);
        const body = (await resp.json()) as any;
        assert.equal(body.token_endpoint_auth_method, "none");
        assert.equal(body.client_secret, undefined);
    });

    it("falls back to client_secret_post for an unrecognized auth method", async () => {
        const { app } = setup();
        const resp = await app.request("/oauth/register", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                client_name: "test",
                redirect_uris: ["https://x.com/cb"],
                token_endpoint_auth_method: "client_secret_basic",
            }),
        });
        assert.equal(resp.status, 201);
        const body = (await resp.json()) as any;
        assert.equal(body.token_endpoint_auth_method, "client_secret_post");
        assert.ok(body.client_secret);
    });
});

describe("/oauth/authorize", () => {
    it("rejects unknown client_id", async () => {
        const { app } = setup();
        const pkce = generatePKCE();
        const params = new URLSearchParams({
            client_id: "unknown",
            redirect_uri: "https://x.com/cb",
            code_challenge: pkce.challenge,
            code_challenge_method: "S256",
        });
        const resp = await app.request(`/oauth/authorize?${params}`);
        assert.equal(resp.status, 400);
        assert.ok((await resp.text()).includes("Unknown client"));
    });

    it("rejects unregistered redirect_uri", async () => {
        const { app } = setup();
        const client = await registerClient(app, "https://legit.com/cb");
        const pkce = generatePKCE();
        const params = new URLSearchParams({
            client_id: client.client_id,
            redirect_uri: "https://evil.com/steal",
            code_challenge: pkce.challenge,
            code_challenge_method: "S256",
        });
        const resp = await app.request(`/oauth/authorize?${params}`);
        assert.equal(resp.status, 400);
        assert.ok((await resp.text()).includes("Invalid redirect URI"));
    });

    it("rejects missing code_challenge", async () => {
        const { app } = setup();
        const client = await registerClient(app);
        const params = new URLSearchParams({
            client_id: client.client_id,
            redirect_uri: "https://app.example.com/callback",
            code_challenge_method: "S256",
        });
        const resp = await app.request(`/oauth/authorize?${params}`);
        assert.equal(resp.status, 400);
        assert.ok((await resp.text()).includes("PKCE"));
    });

    it("rejects code_challenge_method other than S256", async () => {
        const { app } = setup();
        const client = await registerClient(app);
        const params = new URLSearchParams({
            client_id: client.client_id,
            redirect_uri: "https://app.example.com/callback",
            code_challenge: "test",
            code_challenge_method: "plain",
        });
        const resp = await app.request(`/oauth/authorize?${params}`);
        assert.equal(resp.status, 400);
    });

    it("returns HTML form with code and csrf fields", async () => {
        const { app } = setup();
        const client = await registerClient(app);
        const pkce = generatePKCE();
        const { resp, fields } = await getAuthorizePage(app, client.client_id, pkce.challenge);
        assert.equal(resp.status, 200);
        assert.ok(fields.code);
        assert.ok(fields.csrf);
    });
});

describe("/oauth/approve — password validation", () => {
    it("rejects invalid code", async () => {
        const { app } = setup();
        const resp = await submitPassword(app, "bad-code", "bad-csrf", "test-password");
        assert.equal(resp.status, 400);
    });

    it("rejects wrong CSRF token", async () => {
        const { app } = setup();
        const client = await registerClient(app);
        const pkce = generatePKCE();
        const { fields } = await getAuthorizePage(app, client.client_id, pkce.challenge);
        const resp = await submitPassword(app, fields.code, "wrong-csrf", "test-password");
        assert.equal(resp.status, 403);
    });

    it("rejects wrong password", async () => {
        const { app } = setup();
        const client = await registerClient(app);
        const pkce = generatePKCE();
        const { fields } = await getAuthorizePage(app, client.client_id, pkce.challenge);
        const resp = await submitPassword(app, fields.code, fields.csrf, "wrong");
        assert.equal(resp.status, 401);
        assert.ok((await resp.text()).includes("Wrong password"));
    });

    it("redirects with code and state on correct password", async () => {
        const { app } = setup();
        const client = await registerClient(app);
        const pkce = generatePKCE();
        const { fields } = await getAuthorizePage(app, client.client_id, pkce.challenge);
        const resp = await submitPassword(app, fields.code, fields.csrf, "test-password");
        assert.equal(resp.status, 302);
        const location = resp.headers.get("location")!;
        assert.ok(location.includes("code="));
        assert.ok(location.includes("state=test-state"));
    });
});

describe("/oauth/approve — rate limiting", () => {
    it("locks out after 5 failed attempts", async () => {
        const { app } = setup();
        const client = await registerClient(app);
        const pkce = generatePKCE();

        for (let i = 0; i < 5; i++) {
            const { fields } = await getAuthorizePage(app, client.client_id, pkce.challenge);
            const resp = await submitPassword(app, fields.code, fields.csrf, "wrong");
            if (i < 4) {
                assert.equal(resp.status, 401, `attempt ${i + 1} should be 401`);
            } else {
                assert.equal(resp.status, 429, `attempt ${i + 1} should trigger lockout`);
                assert.ok((await resp.text()).includes("Too many attempts"));
            }
        }
    });

    it("resets counters on successful login", async () => {
        const { app } = setup("mypass");
        const client = await registerClient(app);
        const pkce = generatePKCE();

        // Fail 4 times (just under lockout)
        for (let i = 0; i < 4; i++) {
            const { fields } = await getAuthorizePage(app, client.client_id, pkce.challenge);
            await submitPassword(app, fields.code, fields.csrf, "wrong");
        }

        // Succeed
        const { fields } = await getAuthorizePage(app, client.client_id, pkce.challenge);
        const resp = await submitPassword(app, fields.code, fields.csrf, "mypass");
        assert.equal(resp.status, 302);

        // Fail 4 more times — should NOT lock out (counter was reset)
        for (let i = 0; i < 4; i++) {
            const { fields: f } = await getAuthorizePage(app, client.client_id, pkce.challenge);
            const r = await submitPassword(app, f.code, f.csrf, "wrong");
            assert.equal(r.status, 401, `post-reset attempt ${i + 1} should be 401, not 429`);
        }
    });
});

describe("Token Exchange", () => {
    it("issues tokens with correct PKCE", async () => {
        const { app } = setup();
        const tokens = await completeOAuthFlow(app, "test-password");
        assert.ok(tokens.access_token);
        assert.ok(tokens.refresh_token);
        assert.equal(tokens.expires_in, 3600);
    });

    it("rejects incorrect PKCE verifier", async () => {
        const { app } = setup();
        const pkce = generatePKCE();
        const client = await registerClient(app);
        const { fields } = await getAuthorizePage(app, client.client_id, pkce.challenge);
        const approveResp = await submitPassword(app, fields.code, fields.csrf, "test-password");
        const location = approveResp.headers.get("location")!;
        const authCode = new URL(location).searchParams.get("code")!;

        const tokenResp = await app.request("/oauth/token", {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({
                grant_type: "authorization_code",
                code: authCode,
                client_id: client.client_id,
                code_verifier: "wrong-verifier",
                redirect_uri: "https://app.example.com/callback",
            }).toString(),
        });
        assert.equal(tokenResp.status, 400);
        const body = (await tokenResp.json()) as any;
        assert.equal(body.error, "invalid_grant");
    });

    it("rejects wrong client_id at token exchange", async () => {
        const { app } = setup();
        const pkce = generatePKCE();
        const client = await registerClient(app);
        const { fields } = await getAuthorizePage(app, client.client_id, pkce.challenge);
        const approveResp = await submitPassword(app, fields.code, fields.csrf, "test-password");
        const location = approveResp.headers.get("location")!;
        const authCode = new URL(location).searchParams.get("code")!;

        const tokenResp = await app.request("/oauth/token", {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({
                grant_type: "authorization_code",
                code: authCode,
                client_id: "wrong-client-id",
                code_verifier: pkce.verifier,
                redirect_uri: "https://app.example.com/callback",
            }).toString(),
        });
        assert.equal(tokenResp.status, 400);
        const body = (await tokenResp.json()) as any;
        assert.equal(body.error, "invalid_grant");
    });

    it("authorization code is single-use", async () => {
        const { app } = setup();
        const pkce = generatePKCE();
        const client = await registerClient(app);
        const { fields } = await getAuthorizePage(app, client.client_id, pkce.challenge);
        const approveResp = await submitPassword(app, fields.code, fields.csrf, "test-password");
        const location = approveResp.headers.get("location")!;
        const authCode = new URL(location).searchParams.get("code")!;

        // First exchange: success
        const resp1 = await app.request("/oauth/token", {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({
                grant_type: "authorization_code",
                code: authCode,
                client_id: client.client_id,
                code_verifier: pkce.verifier,
                redirect_uri: "https://app.example.com/callback",
            }).toString(),
        });
        assert.equal(resp1.status, 200);

        // Second exchange: fail
        const resp2 = await app.request("/oauth/token", {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({
                grant_type: "authorization_code",
                code: authCode,
                client_id: client.client_id,
                code_verifier: pkce.verifier,
                redirect_uri: "https://app.example.com/callback",
            }).toString(),
        });
        assert.equal(resp2.status, 400);
    });

    it("rejects unsupported grant_type", async () => {
        const { app } = setup();
        const resp = await app.request("/oauth/token", {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({ grant_type: "client_credentials" }).toString(),
        });
        assert.equal(resp.status, 400);
    });
});

describe("Token Refresh", () => {
    function refresh(app: Hono, refreshToken: string) {
        return app.request("/oauth/token", {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: refreshToken }).toString(),
        });
    }

    it("rotates to a new access + refresh token", async () => {
        const { app, validateToken } = setup();
        const tokens = await completeOAuthFlow(app, "test-password");
        assert.ok(validateToken(`Bearer ${tokens.access_token}`));

        const resp = await refresh(app, tokens.refresh_token);
        assert.equal(resp.status, 200);
        const next = (await resp.json()) as any;
        assert.ok(next.access_token);
        assert.notEqual(next.access_token, tokens.access_token);
        assert.notEqual(next.refresh_token, tokens.refresh_token);
        assert.ok(validateToken(`Bearer ${next.access_token}`));
    });

    it("keeps the old access token valid until it expires (no premature revoke)", async () => {
        // A concurrent in-flight request still using the old access token must
        // not be cut off just because another surface refreshed.
        const { app, validateToken } = setup();
        const tokens = await completeOAuthFlow(app, "test-password");
        await refresh(app, tokens.refresh_token);
        assert.ok(validateToken(`Bearer ${tokens.access_token}`));
    });

    it("replays the same successor when the old refresh token is reused within the grace window", async () => {
        const { app } = setup(); // default 60s grace
        const tokens = await completeOAuthFlow(app, "test-password");

        const first = (await (await refresh(app, tokens.refresh_token)).json()) as any;
        const second = (await (await refresh(app, tokens.refresh_token)).json()) as any;

        // Idempotent: a concurrent refresh with the same token converges on the
        // same successor pair instead of erroring or minting a divergent one.
        assert.equal(second.access_token, first.access_token);
        assert.equal(second.refresh_token, first.refresh_token);
    });

    it("rejects reuse of a rotated refresh token once the grace window has passed", async () => {
        const { app } = setup("test-password", { refreshGraceMs: 0 });
        const tokens = await completeOAuthFlow(app, "test-password");

        assert.equal((await refresh(app, tokens.refresh_token)).status, 200);
        await delay(5); // ensure wall-clock advances past the zero-length window

        const reuse = await refresh(app, tokens.refresh_token);
        assert.equal(reuse.status, 400);
        assert.equal(((await reuse.json()) as any).error, "invalid_grant");
    });

    it("the new refresh token works for a subsequent rotation", async () => {
        const { app } = setup();
        const tokens = await completeOAuthFlow(app, "test-password");
        const next = (await (await refresh(app, tokens.refresh_token)).json()) as any;
        const third = await refresh(app, next.refresh_token);
        assert.equal(third.status, 200);
        assert.notEqual(((await third.json()) as any).access_token, next.access_token);
    });

    it("the reaper drops a superseded refresh token after its grace window", async () => {
        const { app, cleanup } = setup("test-password", { refreshGraceMs: 0 });
        const tokens = await completeOAuthFlow(app, "test-password");
        assert.equal((await refresh(app, tokens.refresh_token)).status, 200);
        await delay(5);
        cleanup();
        // Superseded token is gone entirely now — unknown, not just out-of-grace.
        assert.equal((await refresh(app, tokens.refresh_token)).status, 400);
    });

    it("rejects an unknown refresh token", async () => {
        const { app } = setup();
        assert.equal((await refresh(app, "not-a-real-token")).status, 400);
    });
});

describe("validateToken", () => {
    it("returns false for undefined", () => {
        const { validateToken } = setup();
        assert.equal(validateToken(undefined), false);
    });

    it("returns false for non-Bearer header", () => {
        const { validateToken } = setup();
        assert.equal(validateToken("Basic abc"), false);
    });

    it("returns false for unknown token", () => {
        const { validateToken } = setup();
        assert.equal(validateToken("Bearer bad-token"), false);
    });

    it("returns true for valid token from OAuth flow", async () => {
        const { app, validateToken } = setup();
        const tokens = await completeOAuthFlow(app, "test-password");
        assert.ok(validateToken(`Bearer ${tokens.access_token}`));
    });
});
