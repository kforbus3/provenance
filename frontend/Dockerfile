# syntax=docker/dockerfile:1
# Build the React app and serve it via nginx, which also reverse-proxies the
# API + WebSocket traffic so the browser sees a single origin.
#
# NOTE: the build context is the repository root (see deploy/compose), not the
# frontend/ directory. The in-app help bundle is generated at build time from the
# repo-root docs/ (scripts/build-help.mjs), so docs/ must be present in the image
# — hence the repo-root context and the `COPY docs/` below.

FROM node:25-alpine AS build
WORKDIR /app
COPY frontend/package.json frontend/package-lock.json* ./
RUN npm install
COPY frontend/ ./
# The help build step (npm prebuild) reads ../../docs relative to /app/scripts,
# i.e. /docs in the image. Without this, help ships empty and the Help page fails.
COPY docs/ /docs/
RUN npm run build

FROM nginx:1.30-alpine AS runtime
# Alpine fixes reach its package repository before the nginx image is rebuilt
# with them (busybox r32 and zlib 1.4 were out while the image still carried
# r31 and 1.3.2), so take them at build time instead of waiting.
RUN apk upgrade --no-cache
# nginx.conf is an envsubst template: the base image renders it into
# /etc/nginx/conf.d/ at startup, substituting BACKEND_HOST (below) and the
# resolver. Default targets the Compose service name; Kubernetes overrides
# BACKEND_HOST to the backend Service (e.g. provenance-backend:8080).
ENV BACKEND_HOST=backend:8080
COPY frontend/nginx.conf /etc/nginx/templates/default.conf.template
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 80
