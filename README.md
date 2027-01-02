# tapdesk-relay

[![CI](https://github.com/wangyanshang/tapdesk-relay/actions/workflows/ci.yml/badge.svg)](https://github.com/wangyanshang/tapdesk-relay/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/wangyanshang/tapdesk-relay/tree/main/cloudflare)
[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/wangyanshang/tapdesk-relay)

**Zero-knowledge, stateless WebSocket signaling and ciphertext relay for [TapDesk](https://wangyanshang.github.io/tapdesk/).**

`tapdesk-relay` (`v3.1.0`) lets your phone reach your Mac or Windows PC over 5G/cellular or restrictive NATs without opening firewall ports or installing a VPN — while never seeing your pairing secret, desktop credentials, screen pixels, keystrokes, or clipboard data.

## Get TapDesk

<a href="https://wangyanshang.github.io/tapdesk/">
  <img src="https://wangyanshang.github.io/tapdesk/og-tapdesk.png" alt="TapDesk — AI Agent Cockpit and Zero-Knowledge Native Mac & Windows Remote Control" width="760" />
</a>

- **Android — Google Play (LIVE across 178 regions):** [Install TapDesk on Google Play](https://play.google.com/store/apps/details?id=cn.mailezhi.mactap) — Free tier forever over LAN, Tailscale, or your own self-hosted `tapdesk-relay`; optional Pro unlocks managed cloud relay & multi-device perks at **$9.99/yr** (with a 7-day free trial) or **$14.99 lifetime** (one-time purchase).
- **macOS Companion v2.5.5 (Apple Notarized Universal DMG):** [Download TapDesk-Mac-2.5.5.dmg](https://github.com/wangyanshang/tapdesk/releases/download/mac-v2.5.5/TapDesk-Mac-2.5.5.dmg) (`SHA-256: 71feb3efde059fbafa2a40f56b15e18c557da2e1cfcd33ae10ae82f2081b17e1`)
- **iOS & Apple Watch Public TestFlight (v2.9.7 Free Beta):** [Join Public TestFlight](https://testflight.apple.com/join/YtPqT7DB)
- **Website & 15s Live Demo:** [wangyanshang.github.io/tapdesk](https://wangyanshang.github.io/tapdesk/)

- **Zero-Knowledge Ciphertext Forwarding:** Every tunnel frame is end-to-end encrypted between your phone and computer using **MT3E** (ephemeral Curve25519 ECDH + HKDF-SHA256 + AES-256-GCM with monotonic sequence anti-replay). The relay only forwards opaque binary WebSocket frames.
- **Spike-Hardened Sharded Architecture (`v3.1.0`):** Cloudflare Workers routes hosts and tunnels across deterministic Durable Object shards (`shard-0`..`shard-15`, configurable via `SHARD_COUNT`) plus lightweight pairing-code directory buckets (`pair-dir-0`..`pair-dir-15`), enforces 2.5 MiB/s per-tunnel sliding-window bandwidth limits, eliminates per-frame `serializeAttachment()` overhead, and defends `/ws/host`, `/ws/pair`, and `/ws/tunnel` with zero-SQLite in-memory per-IP token-bucket rate limiting.
- **Minimal Public `/health` + Admin Telemetry Gate:** Public `GET /health` returns only `{"ok":true,"service":"tapdesk-relay","version":"3.1.0"}` without exposing live host/tunnel counts; detailed metrics are gated behind `Authorization: Bearer <HEALTH_ADMIN_TOKEN>`.
- **100% Protocol v3 Compatible:** Both the Go server and the Cloudflare Workers Durable Object implementation pass the exact same `cmd/e2e-probe` wire contract and work seamlessly with TapDesk Mac Companion (`2.3.1+`), Windows Companion (`1.0.1+`), and mobile clients.

---

## Option 1: $0 Deploy on Cloudflare Workers (Recommended — No Credit Card, 0ms Cold Start)

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/wangyanshang/tapdesk-relay/tree/main/cloudflare)

The [`cloudflare/`](cloudflare/) directory contains a complete TypeScript Worker + Sharded SQLite Hibernatable Durable Object implementation of Relay Protocol v3 (`new_sqlite_classes` runs on the **Workers Free Plan with zero credit card required**). Idle host connections hibernate with `0` duration billing and wake instantaneously on incoming messages.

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
# {"ok":true,"service":"tapdesk-relay","version":"3.1.0"}
```

### Upgrading to Cloudflare Workers Paid ($5/mo) & Custom Domain

See the commented **Paid-Tier Production Launch Template** at the bottom of [`cloudflare/wrangler.toml`](cloudflare/wrangler.toml) to raise limits (`MAX_ACTIVE_TUNNELS = "500"`, `MAX_REGISTERED_HOSTS = "10000"`) and bind a custom domain (`routes = ["relay.tapdesk.app/*"]`). To enable admin metrics on `/health`, set the secret via Wrangler (never commit plaintext tokens):

```bash
npx wrangler secret put HEALTH_ADMIN_TOKEN
curl -H "Authorization: Bearer <your-token>" https://relay.tapdesk.app/health
```

### Sharded Routing Migration & Backward Compatibility (`v3.0.0` → `v3.1.0`)

- **Zero Destructive DO Migration:** `v3.1.0` reuses the existing `TapDeskRelayHub` SQLite Durable Object class (`tag = "v1"` in `wrangler.toml`). No Durable Object class deletion or schema migration is required.
- **Deterministic Shards + Pairing Directory:** Hosts/tunnels route by `fnv1a32(hostId) % SHARD_COUNT` (default `16`). Short-lived 6-digit pairing slot hashes register in lightweight bucketed directory shards (`pair-dir-0`..`pair-dir-15`) with TTL so `/ws/pair?slot=...` resolves across shards with zero loss, and relay-issued `sessionId` tokens (`s<shard>-<uuid>`) route `/ws/pair-host` and `/ws/tunnel?role=host` back to the owning shard in O(1).
- **100% Legacy Client Compatible:** Existing Mac (`2.3.1–2.5.0`), Windows (`1.0.0–1.0.2`), and iOS clients connecting to `/ws/host` without `?hostId=` are accepted on an intake shard and register a canonical-shard route pointer automatically so `/ws/tunnel?role=client&hostId=...` forwards transparently. Newer clients may optionally pass `/ws/host?hostId=<uuid>` to skip the intake pointer hop.
- **Rolling Upgrade Behavior:** Deploying `v3.1.0` over a running `v3.0.0` `"global-v3"` Worker causes connected hosts to reconnect cleanly within their standard 1–2s backoff cycle onto the new sharded isolates while the legacy `"global-v3"` DO drains and hibernates.

Run the Go end-to-end wire probe locally against `wrangler dev`:

```bash
# Terminal 1
cd cloudflare && npx wrangler dev --port 18911

# Terminal 2
go run ./cmd/e2e-probe -base http://127.0.0.1:18911
```

---

## Option 2: Self-Host with Docker Compose (Prebuilt Multi-Arch GHCR Image)

Prebuilt `linux/amd64` and `linux/arm64` images are published automatically to GitHub Container Registry (`ghcr.io/wangyanshang/tapdesk-relay:latest`) via [`.github/workflows/docker-publish.yml`](.github/workflows/docker-publish.yml), so `docker compose up -d` starts in ~2 seconds without compiling Go locally:

```bash
git clone https://github.com/wangyanshang/tapdesk-relay.git
cd tapdesk-relay
docker compose up -d
```

Verify the relay is healthy:

```bash
curl http://127.0.0.1:18910/health
```

Expected public response:

```json
{
  "ok": true,
  "service": "tapdesk-relay",
  "version": "3.1.0"
}
```

When `HEALTH_ADMIN_TOKEN` is configured, pass `Authorization: Bearer <token>` to retrieve live metrics (`registeredHosts`, `activeTunnels`, `memoryAllocBytes`, `uptimeSec`).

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

> **Note for Docker reverse proxies:** The provided `Dockerfile` and `docker-compose.yml` set `TRUST_PROXY_HEADERS=private` so `X-Real-IP` / `X-Forwarded-For` headers sent by Caddy/Nginx on a Docker bridge network are honored for per-IP rate limiting on `/ws/host`, `/ws/pair`, and `/ws/tunnel`.

---

## Option 3: $0 Backup Deploy on Render Free (Docker Blueprint)

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/wangyanshang/tapdesk-relay)

This repository includes [`render.yaml`](render.yaml) for one-click deployment on Render's Free Docker Web Service tier (no credit card required, tuned conservatively to `1000` hosts / `50` tunnels / `64 MiB` soft heap limit).

> **Cold-start note:** Render Free instances spin down after **15 minutes of inactivity** and take ~30–50 seconds to wake on the first request. For instant 0ms always-on wakeups at $0, use **Option 1 (Cloudflare Workers)** above.

### Building From Source (Go 1.24+)

```bash
go build -trimpath -ldflags="-s -w" -o tapdesk-relay .
PORT=18910 ./tapdesk-relay
```

---

## Configuring TapDesk Clients for Your Custom Relay

1. Deploy `tapdesk-relay` via Cloudflare Workers (`https://tapdesk-relay.<subdomain>.workers.dev/`) or Docker behind HTTPS/WSS.
2. In **TapDesk Mac Companion (`v2.3.1+`)** (open **Details → Built-in 5G Relay**) or **TapDesk Windows Companion (`v1.0.2+`)** (enter your URL in the **5G Relay URL** field on the Pairing Card and click **Apply**), paste your relay base URL.
3. Pair your phone via **QR code** or **6-digit pairing code** — the custom `relayUrl` is embedded in the zero-password pairing bundle (`rl=` / `PairingBundle.relayUrl`), so your mobile client automatically uses your relay for all future 5G sessions.

---

## Environment Variables

All operational limits, fair-use rate limits, and timeouts are configurable via environment variables. Go durations accept standard syntax (`10s`, `2m`, `10m`).

| Variable | Go Default (`docker-compose.yml`) | Cloudflare Default (`wrangler.toml`) | Description |
| :--- | :--- | :--- | :--- |
| `PORT` | *(unset)* | *(n/a)* | Convenience port binding (`:<PORT>`). Used when `LISTEN_ADDR` is not set. |
| `LISTEN_ADDR` | `127.0.0.1:18910` (`0.0.0.0:18910` in Docker) | *(n/a)* | Explicit HTTP bind address. Overrides `PORT`. |
| `TRUST_PROXY_HEADERS` | `loopback` (`private` in Docker) | *(uses `CF-Connecting-IP`)* | When to trust `X-Real-IP` / `X-Forwarded-For`: `loopback`, `private`, `all`, or `none`. |
| `SHARD_COUNT` | *(n/a)* | `16` | Number of deterministic Cloudflare Durable Object shards (`1..256`). |
| `MAX_REGISTERED_HOSTS` | `10000` | `1000` (per shard; `10000` in Paid template) | Maximum concurrent registered desktop hosts. |
| `MAX_ACTIVE_TUNNELS` | `500` | `50` (per shard; `500` in Paid template) | Cap on concurrent active relay tunnels. |
| `MAX_TUNNELS_PER_HOST` | `4` | `4` | Maximum concurrent relay tunnels per single desktop host. |
| `MAX_TUNNEL_BYTES_PER_SEC` | `2621440` | `2621440` | Per-direction bandwidth cap per tunnel (`2.5 MiB/s` matching Terms). |
| `MAX_CONTROL_TEXT_BYTES` | `65536` | `65536` | Maximum control JSON frame size on `/ws/host` (`64 KiB`). |
| `MAX_BINARY_FRAME_BYTES` | `4194304` | `4194304` | Maximum binary WebSocket frame size forwarded in tunnels (`4 MiB`). |
| `PAIR_RATE_LIMIT_PER_MIN` | `10` | `10` | Per-IP request cap per minute on `/ws/pair` (anti-brute-force). |
| `HOST_RATE_LIMIT_PER_MIN` | `30` | `30` | Per-IP connection cap per minute on `/ws/host` (anti-slot-flood). |
| `TUNNEL_RATE_LIMIT_PER_MIN` | `60` | `60` | Per-IP connection cap per minute on `/ws/tunnel` (anti-probe-flood). |
| `HEALTH_ADMIN_TOKEN` | *(unset)* | *(unset / Wrangler secret)* | Optional Bearer token required to unlock detailed `/health` metrics. |
| `TUNNEL_IDLE_TIMEOUT` | `10m` | `600000` ms (`TUNNEL_IDLE_TIMEOUT_MS`) | Closes a tunnel after bidirectional inactivity. |
| `HOST_HEARTBEAT_TIMEOUT` | `75s` | `75` s (`HOST_HEARTBEAT_TTL_SEC`) | Read deadline on `/ws/host` before an idle host is unregistered. |
| `HOST_REGISTER_TIMEOUT` | `15s` | `15000` ms | Time allowed for a newly connected host to send `host.register`. |
| `PAIR_JOIN_TIMEOUT` | `8s` | `8000` ms (`PAIR_JOIN_TIMEOUT_MS`) | Time allowed for a host to join `/ws/pair-host` after a client arrives. |
| `PAIR_IDLE_TIMEOUT` | `2m` | `120000` ms (`PAIR_IDLE_TIMEOUT_MS`) | Idle timeout for an active pairing binary bridge. |
| `TUNNEL_JOIN_TIMEOUT` | `10s` | `10000` ms (`TUNNEL_JOIN_TIMEOUT_MS`) | Time allowed for a host to join `/ws/tunnel?role=host`. |
| `WRITE_TIMEOUT` | `30s` | *(n/a)* | Per-write deadline for binary tunnel forwarding. |
| `CONTROL_WRITE_TIMEOUT` | `10s` | *(n/a)* | Per-write deadline for JSON signaling messages. |
| `READ_HEADER_TIMEOUT` | `10s` | *(n/a)* | HTTP server `ReadHeaderTimeout`. |
| `HTTP_IDLE_TIMEOUT` | `120s` | *(n/a)* | HTTP server `IdleTimeout`. |
| `MEMORY_LIMIT_MIB` | `256` (`64` on Render Free) | *(n/a)* | Go soft heap memory limit (`debug.SetMemoryLimit`) in MiB. |

---

## HTTP & WebSocket Endpoints (Relay Protocol v3)

| Endpoint | Method / Upgrade | Purpose |
| :--- | :--- | :--- |
| `/health` | `GET` / `HEAD` | Minimal public health check (`{"ok":true,"service":"tapdesk-relay","version":"3.1.0"}`); detailed metrics require `Authorization: Bearer <HEALTH_ADMIN_TOKEN>`. |
| `/ws/host` | WebSocket | Persistent desktop host control channel (`host.register`, `host.update_code`, `ping`/`pong`). Optional `?hostId=<uuid>` hint routes straight to the canonical shard. |
| `/ws/pair?slot=<hash>` | WebSocket | Mobile client joins a pairing session using an opaque SHA-256 slot hash (per-IP rate-limited). |
| `/ws/pair-host?session=<id>` | WebSocket | Desktop host joins the pending pairing session; server bridges opaque MTP2 binary frames. |
| `/ws/tunnel?role=client\|host&...` | WebSocket | Constant-time authenticated rendezvous for end-to-end encrypted MT3E `rfb` or `companion` tunnels (per-IP rate-limited, 2.5 MiB/s capped). |

---

## End-to-End Verification

Run Go unit and race-detector tests locally:

```bash
go vet ./...
go test -race -v -count=1 ./...
```

Run Cloudflare Worker typecheck, unit tests, and dry-run bundle check:

```bash
cd cloudflare
npm run typecheck
npm test
npm run build:check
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
