# MCP server image — builds from source (multi-stage).
#
# The upstream Dockerfile only `COPY dist/ dist/`, assuming CI ran `npm run build`
# first. That makes the image un-reproducible from a plain checkout. This builds
# the TypeScript with tsup inside the image so `docker build` from a fresh clone
# (with submodules) produces the runnable artifact on its own.
#
# NOTE: the tsup build needs the vendored submodule at lib/livesync-commonlib.
# Clone with `--recurse-submodules` (or run `git submodule update --init`) first.

# syntax=docker/dockerfile:1

# ---- Builder: compile TypeScript -> dist/ ----
FROM node:22-slim AS builder
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
# Everything the tsup build reads: entry + stubs (src/), the vendored
# livesync-commonlib source (lib/), and the build config.
COPY tsconfig.json tsup.config.ts ./
COPY src ./src
COPY lib ./lib
RUN npm run build

# ---- Runtime: production deps + built bundle ----
FROM node:22-slim AS runtime
WORKDIR /app
ENV NODE_ENV=production
# curl is only for the healthcheck below; node:22-slim doesn't ship it.
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY --from=builder /app/dist ./dist

EXPOSE 8787

# Liveness probe: the OAuth discovery document is a cheap, unauthenticated 200
# whenever MCP_AUTH_TOKEN is set (the intended remote-deploy configuration).
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${PORT:-8787}/.well-known/oauth-protected-resource" || exit 1

CMD ["node", "dist/main.js"]
