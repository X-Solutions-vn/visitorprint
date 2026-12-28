FROM node:26-slim
ENV NODE_ENV=production DB_FILE=/data/visitorprint.db
WORKDIR /app
COPY package.json package-lock.json LICENSE NOTICE ./
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force
COPY src ./src
COPY public ./public
# A named volume mounted here takes over this owner.
RUN mkdir /data && chown node:node /data
USER node
EXPOSE 8080 8443
# The certificate names the site, not 127.0.0.1.
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s CMD ["node", "-e", "const tls = process.env.TLS_KEY; require(tls ? 'https' : 'http').get({ host: '127.0.0.1', port: process.env.PORT || (tls ? 8443 : 8080), path: '/health', rejectUnauthorized: false }, res => process.exit(res.statusCode === 200 ? 0 : 1)).on('error', () => process.exit(1))"]
CMD ["node", "src/server.js"]
