FROM golang:1.26-alpine AS builder
ENV GOTOOLCHAIN=auto

WORKDIR /src
RUN apk add --no-cache ca-certificates tzdata

COPY go.work ./
COPY packages/go-pkg/go.mod packages/go-pkg/go.sum* ./packages/go-pkg/
COPY server/go.mod server/go.sum* ./server/
COPY agent/go.mod agent/go.sum* ./agent/

WORKDIR /src/server
RUN go mod download

WORKDIR /src
COPY packages/go-pkg ./packages/go-pkg
COPY server ./server

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/nexuswan-server ./server/cmd/server

# Zero-privilege minimal runtime image
FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata wget && \
    addgroup -S nexuswan && adduser -S -G nexuswan nexuswan

WORKDIR /app
COPY --from=builder /out/nexuswan-server /app/nexuswan-server

USER nexuswan
EXPOSE 8080

ENTRYPOINT ["/app/nexuswan-server"]
