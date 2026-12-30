FROM node:24-alpine AS builder
WORKDIR /app
COPY package*.json tsconfig.json ./
RUN npm ci --ignore-scripts
COPY src ./src
RUN npm run build

FROM node:24-alpine
WORKDIR /app
RUN addgroup -S fairshield && adduser -S fairshield -G fairshield
COPY --from=builder /app/package*.json ./
COPY --from=builder /app/dist ./dist
USER fairshield
ENTRYPOINT ["node", "/app/dist/cli/index.js"]
CMD ["--help"]
