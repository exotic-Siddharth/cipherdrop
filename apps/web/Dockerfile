# CipherDrop web image (spec section 16): the built SPA served by nginx with the section 12 security headers and an
# /api reverse proxy (deploy/nginx.conf). Build context = repository root:
#   docker build -f apps/web/Dockerfile -t cipherdrop-web .
# Both base images are pinned by their multi-platform index digest, in literal FROM lines so Dependabot can propose
# the bumps (see apps/api/Dockerfile; the node reference must be the same in both files, scripts/image-pins.test.mjs
# checks it). No `syntax` parser directive, as in apps/api/Dockerfile: the build uses the builder's own Dockerfile
# frontend.

FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS build
WORKDIR /repo
COPY package.json package-lock.json tsconfig.base.json ./
COPY packages/crypto/package.json packages/crypto/
COPY packages/shared/package.json packages/shared/
COPY apps/api/package.json apps/api/
COPY apps/web/package.json apps/web/
# The SPA and the workspace packages it bundles; no scripts needed (the API's Prisma client is not part of it).
RUN npm ci -w @cipherdrop/web --ignore-scripts
COPY packages packages
# .dockerignore keeps apps/web/.env out: no VITE_DEMO_CREDENTIALS is ever baked into a production bundle.
COPY apps/web apps/web
# Served at /SECURITY.md (linked from /how-it-works); the build copies it into dist.
COPY docs/SECURITY.md docs/SECURITY.md
# The contact and policy of /.well-known/security.txt (apps/web/securityTxt.ts; empty = the CipherDrop project's own).
# docker-compose.prod.yml passes them from .env.production. The build fails on a value that is not a valid URI.
# The build step also writes security.txt's Expires (build date + 180 days). A changed argument or source reruns it;
# an unchanged rebuild is a cache hit that keeps the old date, so renew it with `docker build --no-cache`.
ARG SECURITY_TXT_CONTACT=
ARG SECURITY_TXT_POLICY=
RUN npm run build -w @cipherdrop/web

FROM nginx:1.31-alpine@sha256:25a0ee122bb000ec1286aa01f6dd34c8e01fb1a2c730e723398c513093cdc2c8 AS runtime
RUN rm -f /etc/nginx/conf.d/default.conf
COPY deploy/nginx.conf /etc/nginx/conf.d/cipherdrop.conf
COPY --from=build /repo/apps/web/dist /usr/share/nginx/html
EXPOSE 80
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=5 \
  CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1/healthz"]
