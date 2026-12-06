FROM node:24-alpine AS builder
WORKDIR /app

COPY server/package*.json ./server/
COPY client/package*.json ./client/
RUN npm --prefix server ci && npm --prefix client ci

COPY server ./server
COPY client ./client
RUN npm --prefix server run build && npm --prefix client run build

FROM node:24-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production
ENV PORT=4000
ENV DB_PATH=/app/data/relayguard.db
ENV ENABLE_DEMO_SINKS=false

COPY --from=builder /app/server/package*.json ./server/
RUN npm --prefix server ci --omit=dev
COPY --from=builder /app/server/dist ./server/dist
COPY --from=builder /app/client/dist ./client/dist

RUN mkdir -p /app/data && chown -R node:node /app
USER node

EXPOSE 4000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD wget -qO- http://127.0.0.1:4000/health || exit 1

CMD ["node", "server/dist/index.js"]
