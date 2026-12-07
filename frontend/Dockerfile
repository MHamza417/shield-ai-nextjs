FROM node:24.19.0-alpine AS build
WORKDIR /app
ENV NEXT_TELEMETRY_DISABLED=1
COPY package.json package-lock.json ./
RUN npm ci --no-fund
COPY . .
RUN npm run build
FROM node:24.19.0-alpine
WORKDIR /app
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 HOSTNAME=0.0.0.0 PORT=3000
RUN addgroup -S -g 10001 shield && adduser -S -u 10001 -G shield shield
COPY --from=build --chown=shield:shield /app/.next/standalone ./
COPY --from=build --chown=shield:shield /app/.next/static ./.next/static
COPY --from=build --chown=shield:shield /app/public ./public
USER 10001:10001
EXPOSE 3000
CMD ["node", "server.js"]
