FROM node:20-alpine
WORKDIR /app
RUN corepack enable
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY apps/api/package.json apps/api/package.json
COPY apps/web/package.json apps/web/package.json
COPY packages/shared/package.json packages/shared/package.json
COPY packages/sethu-client/package.json packages/sethu-client/package.json
COPY services/agents-stub/package.json services/agents-stub/package.json
RUN pnpm install --frozen-lockfile
COPY . .
RUN pnpm --filter @avyav/api build
EXPOSE 8080
CMD ["sh", "-c", "pnpm --filter @avyav/api db:migrate && pnpm --filter @avyav/api start"]
