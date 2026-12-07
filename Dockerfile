FROM node:24-alpine
WORKDIR /app
COPY package.json ./
COPY bin ./bin
COPY src ./src
COPY sql ./sql
ENTRYPOINT ["node", "./bin/pg-readonly-guard-mcp.mjs", "--dry-run"]
