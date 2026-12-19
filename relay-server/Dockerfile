FROM node:22-alpine
WORKDIR /app
COPY server.js ./
COPY web ./web
EXPOSE 8080
USER node
HEALTHCHECK --interval=30s --timeout=5s CMD wget -qO- http://127.0.0.1:${PORT:-8080}/health >/dev/null || exit 1
CMD ["node", "server.js"]
