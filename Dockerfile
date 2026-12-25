# syntax=docker/dockerfile:1

FROM golang:1.24-alpine AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/tapdesk-relay .

FROM alpine:3.21
RUN apk add --no-cache ca-certificates wget \
    && adduser -D -H -u 10001 tapdesk

COPY --from=builder /out/tapdesk-relay /usr/local/bin/tapdesk-relay

USER tapdesk
ENV LISTEN_ADDR=0.0.0.0:18910
ENV TRUST_PROXY_HEADERS=private
EXPOSE 18910

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:18910/health || exit 1

ENTRYPOINT ["/usr/local/bin/tapdesk-relay"]
