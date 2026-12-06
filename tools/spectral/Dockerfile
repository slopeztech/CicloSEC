FROM node:24.11.1-bookworm-slim@sha256:48abc13a19400ca3985071e287bd405a1d99306770eb81d61202fb6b65cf0b57

WORKDIR /opt/ciclosec
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund \
    && npm cache clean --force
COPY ruleset.yaml ./
LABEL tech.slopez.ciclosec.spectral-profile="offline-6.15.0-v1"
USER 65534:65534
