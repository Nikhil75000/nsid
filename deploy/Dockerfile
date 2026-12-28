# ==============================================================================
# NSID Multi-Stage Production Dockerfile (Server + Built SPA + Demo Client)
# ==============================================================================
FROM node:24-alpine AS builder
WORKDIR /app

COPY package.json package-lock.json ./
COPY packages/server/package.json packages/server/
COPY packages/web/package.json packages/web/
COPY packages/demo-client/package.json packages/demo-client/

RUN npm ci

COPY packages ./packages
RUN npm run build

# ==============================================================================
# Runtime Stage (Minimal, Non-Root)
# ==============================================================================
FROM node:24-alpine AS runtime
WORKDIR /app
ENV NODE_ENV=production

COPY package.json package-lock.json ./
COPY packages/server/package.json packages/server/
COPY packages/web/package.json packages/web/
COPY packages/demo-client/package.json packages/demo-client/

RUN npm ci --omit=dev

COPY --from=builder /app/packages/server/dist ./packages/server/dist
COPY --from=builder /app/packages/web/dist ./packages/web/dist
COPY --from=builder /app/packages/demo-client/dist ./packages/demo-client/dist

RUN mkdir -p /app/data && chown -R node:node /app
USER node

EXPOSE 4000
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:4000/healthz || exit 1

CMD ["node", "packages/server/dist/index.js"]
