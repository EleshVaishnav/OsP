FROM node:24-alpine AS build
WORKDIR /app
COPY package.json package-lock.json tsconfig.json ./
RUN npm ci
COPY scripts ./scripts
COPY src ./src
COPY tests ./tests
COPY migrations ./migrations
RUN npm run check:boundaries && npm run build

FROM node:24-alpine AS runtime
WORKDIR /app
ENV NODE_ENV=production
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY --from=build /app/dist ./dist
COPY migrations ./migrations
COPY ui ./ui
USER node
EXPOSE 8080
CMD ["node", "dist/src/main.js", "--role=server"]
