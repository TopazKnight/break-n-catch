FROM node:26.15.0-alpine3.24 AS builder

WORKDIR /app

COPY package*.json ./
RUN npm ci --omit=dev

COPY src ./src

FROM dhi.io/node:26.15.0-alpine3.24 AS runtime

WORKDIR /app

ENV NODE_ENV=production

COPY --from=builder /app /app

EXPOSE 3000

ENTRYPOINT ["node"]
CMD ["src/server.js"]
