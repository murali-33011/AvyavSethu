FROM node:20-alpine AS build
WORKDIR /app
RUN corepack enable
COPY . .
RUN pnpm install --frozen-lockfile
ENV API_INTERNAL_BASE=http://api:8080
RUN pnpm --filter @avyav/web build
EXPOSE 3000
CMD ["pnpm", "--filter", "@avyav/web", "start"]
