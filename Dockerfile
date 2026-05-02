FROM node:22-bookworm-slim AS deps
WORKDIR /app
COPY package*.json ./
RUN npm ci

FROM node:22-bookworm-slim AS build
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN npm run build

FROM node:22-bookworm-slim AS runner
WORKDIR /app

RUN apt-get update \
  && apt-get install -y --no-install-recommends openssl ca-certificates \
  && rm -rf /var/lib/apt/lists/*

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=3000
ENV OPENSSL_PATH=openssl

COPY --from=build /app/.output ./.output
RUN mkdir -p /app/data/certificates /app/data/root-certificates \
  && chown -R node:node /app

USER node
EXPOSE 3000

CMD ["node", ".output/server/index.mjs"]
