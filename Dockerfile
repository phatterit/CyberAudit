FROM node:22-alpine

WORKDIR /app

COPY package.json server.js ./
COPY bin ./bin
COPY src ./src
COPY public ./public

ENV HOST=0.0.0.0 PORT=3000 NODE_ENV=production

USER node

EXPOSE 3000

CMD ["node", "server.js"]
