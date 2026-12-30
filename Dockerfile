# syntax=docker/dockerfile:1
#
# mssql-mcp-server container image.
#
#   docker build -t mssql-mcp-server .
#
#   # stdio (an MCP client starts the container):
#   docker run -i --rm -e MSSQL_SERVER=db -e MSSQL_DATABASE=app \
#     -e MSSQL_USER=mcp_readonly -e MSSQL_PASSWORD_FILE=/run/secrets/mssql_password \
#     mssql-mcp-server
#
#   # Streamable HTTP (a shared server; authentication is required off loopback):
#   docker run --rm -p 8080:8080 -e MSSQL_TRANSPORT=http -e MSSQL_HTTP_HOST=0.0.0.0 \
#     -e MSSQL_HTTP_TOKENS_FILE=/run/secrets/mcp_tokens ... mssql-mcp-server

# --- build stage -----------------------------------------------------------
# Both stages pin the same multi-arch digest; Dependabot keeps it current.
FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts
COPY tsconfig.json ./
COPY src ./src
RUN npm run build && npm prune --omit=dev

# --- runtime stage ---------------------------------------------------------
FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400
ENV NODE_ENV=production \
    MSSQL_HTTP_PORT=8080
# Patch OS packages and drop npm: the runtime only needs node, and the bundled
# npm carries its own vulnerable dependencies.
RUN apk upgrade --no-cache \
    && rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx
WORKDIR /app
COPY --from=build --chown=root:root /app/node_modules ./node_modules
COPY --from=build --chown=root:root /app/build ./build
COPY --chown=root:root package.json LICENSE README.md ./
# Writable locations for the optional audit file and exports; the code itself
# stays root-owned and read-only to the runtime user.
RUN mkdir -p /data/audit /data/export && chown -R node:node /data
USER node
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD if [ "$MSSQL_TRANSPORT" = "http" ]; then wget -qO- "http://127.0.0.1:${MSSQL_HTTP_PORT}/healthz" >/dev/null || exit 1; fi
ENTRYPOINT ["node", "/app/build/index.js"]
