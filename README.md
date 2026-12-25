# tapdesk-relay

[![CI](https://github.com/wangyanshang/tapdesk-relay/actions/workflows/ci.yml/badge.svg)](https://github.com/wangyanshang/tapdesk-relay/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Zero-knowledge, stateless WebSocket signaling and ciphertext relay for [TapDesk](https://wangyanshang.github.io/tapdesk/).**

`tapdesk-relay` lets your phone reach your Mac or Windows PC over 5G/cellular or restrictive NATs without opening firewall ports or installing a VPN — while never seeing your pairing secret, desktop credentials, screen pixels, keystrokes, or clipboard data.

- **Zero-Knowledge Ciphertext Forwarding:** Every tunnel frame is end-to-end encrypted between your phone and computer using **MT3E** (ephemeral Curve25519 ECDH + HKDF-SHA256 + AES-256-GCM with monotonic sequence anti-replay). The relay only forwards opaque binary WebSocket frames.
- **$0 Serverless or Lightweight Docker:** Deploy free on **Cloudflare Workers (SQLite Hibernatable Durable Objects — no credit card, 0ms cold start)**, on **Render Free**, or self-host the 64 MiB Go binary via Docker Compose.
- **100% Protocol v3 Compatible:** Both the Go server and the Cloudflare Workers Durable Object implementation pass the exact same `cmd/e2e-probe` wire contract and work seamlessly with TapDesk Mac Companion (`2.3.1+`), Windows Companion (`1.0.1+`), and mobile clients.

---

## Option 1: $0 Deploy on Cloudflare Workers (Recommended — No Credit Card, 0ms Cold Start)

The [`cloudflare/`](cloudflare/) directory contains a complete TypeScript Worker + SQLite-backed Hibernatable Durable Object implementation of Relay Protocol v3 (`new_sqlite_classes` runs on the **Workers Free Plan with zero credit card required**). Idle host connections hibernate with `0` duration billing and wake instantaneously on incoming messages.

```bash
git clone https://github.com/wangyanshang/tapdesk-relay.git
cd tapdesk-relay/cloudflare
npm install
npx wrangler login
npx wrangler deploy
```

Wrangler prints your live HTTPS/WSS URL (for example `https://tapdesk-relay.<your-subdomain>.workers.dev`). Verify it:

```bash
curl https://tapdesk-relay.<your-subdomain>.workers.dev/health
```

Run the Go end-to-end wire probe locally against `wrangler dev`:

```bash
# Terminal 1
cd cloudflare && npx wrangler dev --port 18911

# Terminal 2
go run ./cmd/e2e-probe -base http://127.0.0.1:18911
```

---

## Option 2: Self-Host with Docker Compose (1 Command)

```bash
git clone https://github.com/wangyanshang/tapdesk-relay.git
cd tapdesk-relay
docker compose up -d
```

Verify the relay is healthy:

```bash
curl http://127.0.0.1:18910/health
```

Expected response:

```json
{
  "ok": true,
  "service": "tapdesk-relay",
  "version": "3.0.0",
  "registeredHosts": 0,
  "activeTunnels": 0,
  "memoryAllocBytes": 1245184,
  "uptimeSec": 12
}
```

### Exposing Over HTTPS / WSS (Caddy Example)

Put Caddy (or Nginx) in front of `127.0.0.1:18910` to terminate TLS with automatic Let's Encrypt certificates:

```caddyfile
relay.example.com {
    reverse_proxy 127.0.0.1:18910 {
        header_up X-Real-IP {remote_host}
        header_up X-Forwarded-For {remote_host}
    }
}
```

> **Note for Docker reverse proxies:** The provided `Dockerfile` and `docker-compose.yml` set `TRUST_PROXY_HEADERS=private` so `X-Real-IP` / `X-Forwarded-For` headers sent by Caddy/Nginx on a Docker bridge network are honored for per-IP pairing rate limiting.

---

## Option 3: $0 Backup Deploy on Render Free (Docker Blueprint)

This repository includes [`render.yaml`](render.yaml) for one-click deployment on Render's Free Docker Web Service tier (no credit card required).

> **Cold-start note:** Render Free instances spin down after **15 minutes of inactivity** and take ~30–50 seconds to wake on the first request. For instant 0ms always-on wakeups at $0, use **Option 1 (Cloudflare Workers)** above.

### Building From Source (Go 1.24+)

```bash
go build -trimpath -ldflags="-s -w" -o tapdesk-relay .
PORT=18910 ./tapdesk-relay
```

---

## Configuring TapDesk Clients for Your Custom Relay

1. Deploy `tapdesk-relay` via Cloudflare Workers (`https://tapdesk-relay.<subdomain>.workers.dev/`) or Docker behind HTTPS/WSS.
2. In **TapDesk Mac Companion (`v2.3.1+`)**, open **Details → Built-in 5G Relay**, paste your relay base URL, and click **Apply**.
3. Pair your phone via **QR code** or **6-digit pairing code** — the custom `relayUrl` is embedded in the zero-password pairing bundle (`rl=` / `PairingBundle.relayUrl`), so your mobile client automatically uses your relay for all future 5G sessions.

---

## Environment Variables (Go Server)

All operational limits, fair-use rate limits, and timeouts are configurable via environment variables. Durations accept Go duration syntax (`10s`, `2m`, `10m`).

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PORT` | *(unset)* | Convenience port binding (`:<PORT>`). Used when `LISTEN_ADDR` is not set. |
| `LISTEN_ADDR` | `127.0.0.1:18910` | Explicit HTTP bind address (`0.0.0.0:18910` in Docker). Overrides `PORT`. |
| `TRUST_PROXY_HEADERS` | `loopback` (`private` in Docker) | When to trust `X-Real-IP` / `X-Forwarded-For`: `loopback`, `private`, `all`, or `none`. |
| `MAX_REGISTERED_HOSTS` | `1000` | Maximum concurrent registered desktop hosts. |
| `MAX_ACTIVE_TUNNELS` | `50` | Global cap on concurrent active relay tunnels. |
| `MAX_TUNNELS_PER_HOST` | `4` | Maximum concurrent relay tunnels per single desktop host. |
| `MAX_TUNNEL_BYTES_PER_SEC` | `2621440` | Per-direction GCRA bandwidth limit per tunnel (`2.5 MiB/s` default). |
| `MAX_CONTROL_TEXT_BYTES` | `65536` | Maximum control JSON frame size on `/ws/host` (`64 KiB`). |
| `MAX_BINARY_FRAME_BYTES` | `4194304` | Maximum binary WebSocket frame size forwarded in tunnels (`4 MiB`). |
| `PAIR_RATE_LIMIT_PER_MIN` | `10` | Rolling per-IP request cap on `/ws/pair` to prevent 6-digit slot brute-force. |
| `TUNNEL_IDLE_TIMEOUT` | `10m` | Closes a tunnel after bidirectional inactivity. |
| `HOST_HEARTBEAT_TIMEOUT` | `75s` | Read deadline on `/ws/host` before an idle host is unregistered. |
| `HOST_REGISTER_TIMEOUT` | `15s` | Time allowed for a newly connected host to send `host.register`. |
| `PAIR_JOIN_TIMEOUT` | `8s` | Time allowed for a host to join `/ws/pair-host` after a client arrives. |
| `PAIR_IDLE_TIMEOUT` | `2m` | Idle timeout for an active pairing binary bridge. |
| `TUNNEL_JOIN_TIMEOUT` | `10s` | Time allowed for a host to join `/ws/tunnel?role=host`. |
| `WRITE_TIMEOUT` | `30s` | Per-write deadline for binary tunnel forwarding. |
| `CONTROL_WRITE_TIMEOUT` | `10s` | Per-write deadline for JSON signaling messages. |
| `READ_HEADER_TIMEOUT` | `10s` | HTTP server `ReadHeaderTimeout`. |
| `HTTP_IDLE_TIMEOUT` | `120s` | HTTP server `IdleTimeout`. |
| `MEMORY_LIMIT_MIB` | `64` | Go soft heap memory limit (`debug.SetMemoryLimit`) in MiB. |

---

## HTTP & WebSocket Endpoints (Relay Protocol v3)

| Endpoint | Method / Upgrade | Purpose |
| :--- | :--- | :--- |
| `/health` | `GET` / `HEAD` | JSON health check (`ok`, `service`, `version`, `registeredHosts`, `activeTunnels`, `memoryAllocBytes`, `uptimeSec`). |
| `/ws/host` | WebSocket | Persistent desktop host control channel (`host.register`, `host.update_code`, `ping`/`pong`). |
| `/ws/pair?slot=<hash>` | WebSocket | Mobile client joins a pairing session using an opaque SHA-256 slot hash (IP rate-limited). |
| `/ws/pair-host?session=<id>` | WebSocket | Desktop host joins the pending pairing session; server bridges opaque MTP2 binary frames. |
| `/ws/tunnel?role=client\|host&...` | WebSocket | Constant-time authenticated rendezvous for end-to-end encrypted MT3E `rfb` or `companion` tunnels. |

---

## End-to-End Verification

Run unit and race-detector tests locally:

```bash
go vet ./...
go test -race -v ./...
```

Run the live end-to-end probe against any running Go or Cloudflare Workers relay:

```bash
go run ./cmd/e2e-probe -base http://127.0.0.1:18910
```

---

## Security & Support

- Security Whitepaper & Disclosure: [SECURITY.md](SECURITY.md) & [GitHub Private Security Advisories](https://github.com/wangyanshang/tapdesk-relay/security/advisories/new)
- Support & Bug Reports: [GitHub Issues](https://github.com/wangyanshang/tapdesk-relay/issues)

## License

MIT — see [LICENSE](LICENSE).
