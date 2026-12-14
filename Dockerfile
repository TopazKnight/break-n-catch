FROM node:26.14.0-alpine3.23 AS builder

WORKDIR /app

COPY package*.json ./
RUN npm ci --omit=dev

COPY src ./src

FROM dhi.io/node:26.14.0-alpine3.23 AS runtime

WORKDIR /app

ENV NODE_ENV=production

COPY --from=builder /app /app

EXPOSE 3000

ENTRYPOINT ["node"]
CMD ["src/server.js"]
