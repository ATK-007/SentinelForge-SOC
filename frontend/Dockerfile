# SentinelForge frontend Dockerfile
FROM node:22-alpine

WORKDIR /app

COPY package.json ./

EXPOSE 5173

CMD ["sh", "-c", "npm install && npm run dev -- --host"]
