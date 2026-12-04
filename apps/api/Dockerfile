FROM node:20-alpine
WORKDIR /app
RUN corepack enable
COPY . .
RUN pnpm install --frozen-lockfile
RUN pnpm --filter @avyav/api build
EXPOSE 8080
CMD ["pnpm", "--filter", "@avyav/api", "exec", "tsx", "src/server.ts"]
