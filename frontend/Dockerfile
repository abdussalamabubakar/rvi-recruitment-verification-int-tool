FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY index.html tsconfig.json tsconfig.node.json vite.config.ts ./
COPY src ./src
COPY public ./public
RUN npm run build

FROM nginx:alpine
# The base image is rebuilt on a schedule, so it lags Alpine's repositories: a
# security fix published since it was built is available but not installed.
# Apply those fixes here. Only the build stage above runs JavaScript; this
# stage runs nginx on a freshly patched set of system packages.
RUN apk upgrade --no-cache
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 80
