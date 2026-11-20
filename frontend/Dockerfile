# ============================================================
# Batitong Web UI — multi-stage build
#   1. build the Vite/React SPA
#   2. serve the static bundle with nginx, which also reverse-proxies
#      /api (incl. WebSocket upgrades) to the web-api container.
# ============================================================

# ---- build stage ----
FROM node:22-alpine AS build
WORKDIR /app

# Install dependencies first (better layer caching).
COPY package.json package-lock.json ./
RUN npm ci

# Build the production bundle.
COPY . .
RUN npm run build

# ---- serve stage ----
FROM nginx:1.27-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 8080
CMD ["nginx", "-g", "daemon off;"]
