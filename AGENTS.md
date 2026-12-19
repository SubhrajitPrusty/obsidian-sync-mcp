# AGENTS.md (fork-only)

Fork of `es617/obsidian-sync-mcp`. Remotes: `origin` = fork, `upstream` = es617. Keep fork changes small and
upstreamable; the fork-only files are this one and the `## Unreleased` CHANGELOG section.

## Setup
- `git submodule update --init` (vendored `lib/livesync-commonlib`, needed by the tsup build), then `npm ci` (Node >= 22).
- Enable the git hooks once per clone: `git config core.hooksPath .githooks`
  (pre-commit = lint + test; pre-push = version/lockfile/CHANGELOG consistency).
- Checks: `npm run lint`, `npm test`, `npm run build`.

## Deploy
- `docker build .` builds from source. `docker-compose.yml` and `deploy/*/Dockerfile` still default to the
  upstream image `ghcr.io/es617/obsidian-sync-mcp:latest`, which does NOT contain the fork's auth/deeplink fixes.
- Live deployment runs on oracle-arm; do not change it from a dev session.

## Syncing upstream
`git fetch upstream` then merge/rebase `upstream/main`. Expect conflicts in CHANGELOG.md, Dockerfile, README.md,
deploy/setup.sh, docker-compose.yml, src/auth.ts, src/auth.test.ts, src/main.ts.
