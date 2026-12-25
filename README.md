# tapdesk-relay

[![CI](https://github.com/wangyanshang/tapdesk-relay/actions/workflows/ci.yml/badge.svg)](https://github.com/wangyanshang/tapdesk-relay/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Zero-knowledge, stateless WebSocket signaling and ciphertext relay for [TapDesk](https://gettapdesk.com).**

`tapdesk-relay` lets your phone reach your Mac or Windows PC over 5G/cellular or restrictive NATs without opening firewall ports or installing a VPN — while never seeing your pairing secret, desktop credentials, screen pixels, keystrokes, or clipboard data.

- **Zero-Knowledge Ciphertext Forwarding:** Every tunnel frame is end-to-end encrypted between your phone and computer using **MT3E** (ephemeral Curve25519 ECDH + HKDF-SHA256 + AES-256-GCM with monotonic sequence anti-replay). The relay only forwards opaque binary WebSocket frames.
- **Zero-Account, Stateless & Lightweight:** No database, no user accounts, no disk writes. Runs comfortably inside a **64 MiB** soft heap limit on a small $5/month VPS.
- **100% Protocol v3 Compatible:** Drop-in compatible with TapDesk Mac Companion (`2.3.1+`), Windows Companion (`1.0.1+`), iOS, Android, and HarmonyOS clients.

---

## Quick Start (1-Command Self-Host with Docker)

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

### Building From Source (Go 1.24+)

```bash
go build -trimpath -ldflags="-s -w" -o tapdesk-relay .
PORT=18910 ./tapdesk-relay
```

You can also override the bind address directly with the `-listen` flag:

```bash
./tapdesk-relay -listen 0.0.0.0:18910
```

---

## Configuring TapDesk Clients for Your Custom Relay

1. Deploy `tapdesk-relay` behind HTTPS/WSS (for example, `https://relay.example.com/` or `wss://relay.example.com/`).
2. In **TapDesk Mac Companion (`v2.3.1+`)**, open **Details → Built-in 5G Relay**, enter your relay base URL (e.g. `https://relay.example.com/` or `wss://relay.example.com/`), and click **Apply**.
3. Pair your phone via **QR code** or **6-digit pairing code** — the custom `relayUrl` is embedded in the zero-password pairing bundle (`rl=` / `PairingBundle.relayUrl`), so your mobile client automatically uses your self-hosted relay for all future 5G sessions.

---

## Environment Variables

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

Run the live end-to-end probe against a running relay instance:

```bash
go run ./cmd/e2e-probe -base http://127.0.0.1:18910
```

---

## Security

Read [SECURITY.md](SECURITY.md) for the complete cryptographic architecture whitepaper (Curve25519 + HKDF-SHA256 + AES-256-GCM zero-knowledge ciphertext forwarding, threat model, and responsible disclosure contact).

## License

MIT — see [LICENSE](LICENSE).
