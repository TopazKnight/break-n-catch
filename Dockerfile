ARG TAG=latest
FROM node:26.15.0-alpine3.24 AS builder

WORKDIR /app

COPY package*.json ./
RUN npm ci --omit=dev

COPY src ./src

FROM dhi.io/node:26.15.0-alpine3.23@sha256:1b565d4b6b49948f64f5c6275d025ca18ca22acdc3791129c2651bbf3b24df24 AS runtime

WORKDIR /app

ENV NODE_ENV=production

COPY --from=builder /app /app

EXPOSE 3000

ENTRYPOINT ["node"]
CMD ["src/server.js"]
