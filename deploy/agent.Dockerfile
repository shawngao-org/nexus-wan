FROM golang:1.26-alpine AS builder
ENV GOTOOLCHAIN=auto

WORKDIR /src
RUN apk add --no-cache ca-certificates tzdata

COPY go.work ./
COPY packages/go-pkg/go.mod packages/go-pkg/go.sum* ./packages/go-pkg/
COPY server/go.mod server/go.sum* ./server/
COPY agent/go.mod agent/go.sum* ./agent/

WORKDIR /src/agent
RUN go mod download

WORKDIR /src
COPY packages/go-pkg ./packages/go-pkg
COPY agent ./agent

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/nexuswan-agent ./agent/cmd/agent

# Edge gateway data-plane runtime image (requires NET_ADMIN & /dev/net/tun at runtime)
FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata iproute2 iproute2-tc nftables wireguard-tools && \
    mkdir -p -m 0700 /var/lib/nexuswan-agent && chmod 0700 /var/lib/nexuswan-agent

WORKDIR /app
COPY --from=builder /out/nexuswan-agent /app/nexuswan-agent
COPY deploy/agent-entrypoint.sh /app/agent-entrypoint.sh
RUN chmod +x /app/agent-entrypoint.sh

ENTRYPOINT ["/app/agent-entrypoint.sh"]
CMD ["/app/nexuswan-agent"]
