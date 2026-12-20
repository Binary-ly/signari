# The Express quickstart as a demo application of deploy/docker-compose.yml's `demo`
# profile, at http://localhost:8091/login. Express and openid-client at the versions
# package.json pins, and everything under them as package-lock.json records it, each
# package checked against the lock's integrity hash by `npm ci`; the base pinned by
# digest, as every image here is (TestEveryBaseImageIsPinnedByDigest).
FROM node:26.15.0-trixie-slim@sha256:d1bc497dd8ceb2b022365a924f667bca16d1cfe64079911ede70f426a8346818
ENV NODE_ENV=production
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund && npm cache clean --force
COPY server.js ./
# The image's own `node` user, by number, so runAsNonRoot can check it. It listens on
# the redirect URI's port, on 127.0.0.1.
USER 1000:1000
CMD ["node", "server.js"]
