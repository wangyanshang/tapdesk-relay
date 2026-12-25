# Security Architecture & Whitepaper — TapDesk Relay Protocol v3

This document describes the cryptographic design, zero-knowledge boundaries, operational threat model, and vulnerability disclosure process for `tapdesk-relay` and the TapDesk **MT3E** / **MTP2** protocols.

---

## 1. Zero-Knowledge Principle

`tapdesk-relay` is designed as a **blind rendezvous and ciphertext forwarder**. Even if a relay server operator is malicious, compromised, or compelled to capture traffic in memory:

- **Cannot decrypt** screen pixels (RFB/VNC), mouse/keyboard events, clipboard text, or companion control commands.
- **Cannot learn** your desktop login password, your 32-byte pairing `sharedKey`, or the plaintext 6-digit pairing code.
- **Cannot spoof** either endpoint or inject, reorder, or replay frames inside an established tunnel.
- **Stores nothing on disk**: all host registrations and active tunnel maps live purely in volatile memory and vanish on disconnect or restart.

---

## 2. Cryptographic Primitives & Key Hierarchy

### 2.1 Long-Term Pairing Key (`sharedKey`)
- Each desktop host generates a cryptographically random 256-bit `sharedKey` stored exclusively in the OS hardware/keychain store (macOS Keychain / Windows DPAPI) and transferred once to paired mobile devices (iOS Keychain / Android Keystore).
- `sharedKey` **never crosses the relay in plaintext**.

### 2.2 Domain-Separated Relay Authentication Token (`hostAuthToken`)
To authorize tunnel rendezvous without ever exposing `sharedKey` to the relay:

```text
hostAuthToken = Base64Std(SHA-256(sharedKey || "MacTap-Relay-HostAuth-v3"))
```

- Because SHA-256 is one-way, possessing `hostAuthToken` on the relay does **not** allow recovering `sharedKey` or deriving MT3E tunnel keys.
- All token comparisons on the relay use `ConstantTimeTokenEqual` (double constant-time compare over SHA-256 digests and raw bytes via `crypto/subtle.ConstantTimeCompare`) to eliminate timing side channels.

### 2.3 Anonymous 6-Digit Pairing Slots (`pairSlotHash`)
During 6-digit code pairing, the desktop host rotates a random 6-digit code every 60 seconds (with a 10-second grace window for the previous code) and publishes only its salted hash to `/ws/host`:

```text
pairSlotHash = Base64URL_NoPad(SHA-256("MacTap-CodeSlot-v3:" || sixDigitCode))
```

- The mobile client computes `pairSlotHash` locally and dials `/ws/pair?slot=<pairSlotHash>`.
- The relay enforces a strict per-IP rolling-window rate limit (`PAIR_RATE_LIMIT_PER_MIN`, default `10/min`, HTTP `429`) before upgrading to WebSocket, while the desktop host enforces a 5-failure lockout cooldown (`60s`) on the MTP2 handshake itself.
- Once paired on the bridge, the two endpoints run **MTP2** (ephemeral Curve25519 ECDH + HKDF-SHA256 + AES-256-GCM bound to the 6-digit code) over opaque binary frames. The relay never parses MTP2 frames.

### 2.4 End-to-End Encrypted Tunnels (`MT3E`)
After `/ws/tunnel` sends `{"type":"tunnel.ready"}` to both peers, the relay switches to raw binary forwarding (`bridgeBinary`) and drops any non-binary text frames. The endpoints perform an **84-byte mutually authenticated Curve25519 handshake**:

1. **ClientHello (84 bytes):** `["MT3E" (4B)] [clientNonce (16B)] [clientEphemeralPub (32B)] [clientTag (32B)]`
   - `clientTag = HMAC-SHA256(sharedKey, "MT3E-C" || clientNonce || clientEphemeralPub)`
2. **ServerHello (84 bytes):** `["MT3E" (4B)] [serverNonce (16B)] [serverEphemeralPub (32B)] [serverTag (32B)]`
   - `serverTag = HMAC-SHA256(sharedKey, "MT3E-S" || serverNonce || serverEphemeralPub || clientNonce || clientEphemeralPub)`
3. **Directional Session Keys (Perfect Forward Secrecy):**
   - `ecdhSecret = X25519(ephemeralPriv, peerEphemeralPub)`
   - `ikm = ecdhSecret || sharedKey`
   - `salt = clientNonce || serverNonce`
   - `c2sKey = HKDF-SHA256(ikm, salt, "MacTap-Tunnel-v3-C2S", 32)`
   - `s2cKey = HKDF-SHA256(ikm, salt, "MacTap-Tunnel-v3-S2C", 32)`
4. **Encrypted Data Frames:**
   - Wire format: `[seq (8B big-endian uint64)] [ciphertext] [GCM tag (16B)]`
   - 12-byte AES-256-GCM nonce: `("C2S\0" or "S2C\0") || seq`, with `seq` authenticated as AAD.
   - Both sides enforce **strictly monotonic sequence numbers** (`0, 1, 2, ...`). Any dropped, duplicated, reordered, or bit-flipped frame immediately fails AEAD verification and terminates the tunnel.

---

## 3. What the Relay Sees vs. Cannot See

| Data | Visible to Relay? | Notes |
| :--- | :---: | :--- |
| Host UUID (`hostId`) & companion version | Yes (RAM only) | Required to route incoming tunnel requests. |
| Derived `hostAuthToken` & `pairSlotHash` | Yes (RAM only) | One-way SHA-256 hashes; cannot derive `sharedKey`. |
| Connection timing & approximate encrypted byte volume | Yes | Standard network metadata for any relay/TLS proxy. |
| `sharedKey` (256-bit pairing secret) | **No** | Never leaves user devices. |
| Desktop login username / password | **No** | Stored only in phone Keychain / Keystore; never in pairing payloads or relay signaling. |
| Screen frames, cursor/keyboard input, clipboard | **No** | Encrypted end-to-end with ephemeral Curve25519 + AES-256-GCM (`MT3E`). |
| Bulk LAN file transfers (`MTF1`) | **No** | Blocked on relay tunnels at the companion host (`CompanionTunnelPrefixGate`); LAN/Tailscale direct only. |

---

## 4. Operational Guardrails & Abuse Prevention

- **Memory Safety:** Soft heap guardrail (`MEMORY_LIMIT_MIB`, default `64 MiB`), bounded frame sizes (`MAX_BINARY_FRAME_BYTES`, default `4 MiB`), pooled 32 KiB copy buffers.
- **Fair-Use Resource Caps:** Configurable `MAX_REGISTERED_HOSTS`, `MAX_ACTIVE_TUNNELS`, `MAX_TUNNELS_PER_HOST`, and smooth GCRA per-direction bandwidth limiter (`MAX_TUNNEL_BYTES_PER_SEC`, default `2.5 MiB/s`).
- **Idle & Deadlock Protection:** Every control socket, join rendezvous, write operation, and binary tunnel has explicit read/write and idle deadlines.
- **Minimal Attack Surface:** Pure Go standard library + `gorilla/websocket`; compiled with `CGO_ENABLED=0`; Docker container runs as non-root UID `10001`.

---

## 5. Reporting a Vulnerability

If you discover a security vulnerability in `tapdesk-relay` or the TapDesk protocol, please report it privately rather than opening a public GitHub issue:

- **Private Security Advisory:** https://github.com/wangyanshang/tapdesk-relay/security/advisories/new
- Please include steps to reproduce, affected versions, and any proof-of-concept details.
- We acknowledge security reports within **48 hours** and coordinate responsible disclosure once a fix is verified.
