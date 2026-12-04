FROM node:22-alpine
WORKDIR /app
RUN corepack enable
COPY . .
RUN pnpm install --no-frozen-lockfile
EXPOSE 8100
CMD ["pnpm", "--filter", "@avyav/agents-stub", "start"]
