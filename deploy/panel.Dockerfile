FROM --platform=$BUILDPLATFORM node:20-alpine AS builder

ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0
RUN corepack enable

WORKDIR /src
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml* tsconfig.base.json ./
COPY packages/shared/package.json ./packages/shared/package.json
COPY packages/ui/package.json ./packages/ui/package.json
COPY panel/package.json ./panel/package.json
COPY client/package.json ./client/package.json
COPY mobile/package.json ./mobile/package.json

RUN pnpm install --filter @nexuswan/shared --filter @nexuswan/ui --filter @nexuswan/panel

COPY packages/shared ./packages/shared
COPY packages/ui ./packages/ui
COPY panel ./panel

RUN pnpm run build:panel

FROM nginx:1.27-alpine

COPY deploy/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=builder /src/panel/dist /usr/share/nginx/html

EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
