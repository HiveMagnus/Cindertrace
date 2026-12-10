ARG RUNTIME_IMAGE=ghcr.io/hivemagnus/hive-node-runtime:26.15.0-1@sha256:c552e2e4c18ebaffe176d2baf6e1fc8165b8e327161f5595949b374f764b10c5
# Build on the runtime image's Node major, so native modules and the bundle match what runs.
FROM node:26.15.0-bookworm-slim@sha256:4a5807762790d6e489c993634938788d597859e636be4c5219f4f3690119ba2f AS build
WORKDIR /build
COPY package.json package-lock.json ./
COPY services/security-fusion/package.json services/security-fusion/package.json
COPY services/security-collector/package.json services/security-collector/package.json
COPY packages/contracts/package.json packages/contracts/package.json
COPY packages/integrations/package.json packages/integrations/package.json
RUN npm ci
COPY . .
RUN npm run build && node scripts/stage-runtime.mjs && node scripts/check-private.mjs --artifact artifacts/runtime
FROM ${RUNTIME_IMAGE} AS runtime
USER root
ENV PATH=/usr/libexec/postgresql18:$PATH
# Maintained PostgreSQL clients use the final distribution's compatible libraries.
# libzstd1 1.6.0 fixes CVE-2026-124851 (zstd 1.5.1 to 1.5.7); the build fails on an older one.
RUN apk add --no-cache 'libzstd1>=1.6.0' postgresql-18-client-base \
  && zstd_version="$(apk info -e -v libzstd1)" && zstd_version="${zstd_version#libzstd1-}" \
  && test "$(apk version -t "$zstd_version" 1.6.0)" != '<' \
  && pg_dump --version && pg_restore --version && psql --version
WORKDIR /app
COPY --from=build /build/artifacts/runtime ./
# Preserve the node-only migration compatibility command; npm is absent from the runtime.
COPY --chmod=0755 scripts/npm-compat.sh /usr/local/bin/npm
ENV NODE_ENV=production
USER node
CMD ["node", "services/security-fusion/dist/index.js"]
