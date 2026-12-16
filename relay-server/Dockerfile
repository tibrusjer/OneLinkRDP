FROM node:20-alpine
WORKDIR /app
COPY server.js ./
COPY web ./web
EXPOSE 8080
USER node
CMD ["node", "server.js"]
