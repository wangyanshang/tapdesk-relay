package relay

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"strings"
	"unicode"
)

// MaxHostIDLength caps accepted hostId length to protect maps and logs.
const MaxHostIDLength = 128

// WebSocket custom close codes defined by TapDesk Relay Protocol v3.
const (
	CloseReplaced        = 4000
	CloseBadRequest      = 4400
	CloseUnauthorized    = 4401
	CloseNotFound        = 4404
	CloseJoinTimeout     = 4408
	CloseTooManyRequests = 4429
)

// MinimalHealthResponse matches unauthenticated GET /health.
type MinimalHealthResponse struct {
	OK      bool   `json:"ok"`
	Service string `json:"service"`
	Version string `json:"version"`
}

// HealthResponse matches admin-authenticated GET /health (Bearer HEALTH_ADMIN_TOKEN).
type HealthResponse struct {
	OK               bool   `json:"ok"`
	Service          string `json:"service"`
	Version          string `json:"version"`
	RegisteredHosts  int    `json:"registeredHosts"`
	ActiveTunnels    int    `json:"activeTunnels"`
	MemoryAllocBytes uint64 `json:"memoryAllocBytes"`
	UptimeSec        int64  `json:"uptimeSec"`
}

// HostInboundMessage parses JSON control messages sent by a companion host over /ws/host.
type HostInboundMessage struct {
	Type             string   `json:"type"`
	HostID           string   `json:"hostId,omitempty"`
	HostAuthToken    string   `json:"hostAuthToken,omitempty"`
	PairSlotHash     string   `json:"pairSlotHash,omitempty"`
	PrevPairSlotHash string   `json:"prevPairSlotHash,omitempty"`
	IPv6Candidates   []string `json:"ipv6Candidates,omitempty"`
	CompanionVersion string   `json:"companionVersion,omitempty"`
	TS               int64    `json:"ts,omitempty"`
}

// HostRegisteredResponse acknowledges host.register.
type HostRegisteredResponse struct {
	Type   string `json:"type"`
	OK     bool   `json:"ok"`
	TTLSec int    `json:"ttlSec"`
}

// PongResponse echoes ping timestamps.
type PongResponse struct {
	Type string `json:"type"`
	TS   int64  `json:"ts"`
}

// HostPairIncomingMessage notifies a host that a mobile client wants to pair.
type HostPairIncomingMessage struct {
	Type      string `json:"type"`
	SessionID string `json:"sessionId"`
}

// HostTunnelIncomingMessage notifies a host that an authenticated client opened a tunnel.
type HostTunnelIncomingMessage struct {
	Type      string `json:"type"`
	SessionID string `json:"sessionId"`
	Target    string `json:"target"`
}

// PairReadyMessage signals both peers that the pairing binary bridge is ready.
type PairReadyMessage struct {
	Type      string `json:"type"`
	SessionID string `json:"sessionId"`
}

// TunnelReadyMessage signals both peers that the encrypted tunnel bridge is ready.
type TunnelReadyMessage struct {
	Type      string `json:"type"`
	SessionID string `json:"sessionId"`
	Target    string `json:"target"`
}

// NormalizeHostID canonicalizes a hostId to trimmed UPPERCASE so lowercase
// (e.g. Windows v1.1.0), mixed-case, and uppercase (Mac / iOS) UUIDs match
// identically across host registration, tunnel lookup, and per-host limits.
// Returns "" for empty, whitespace-only, oversized, or control/whitespace-containing IDs.
func NormalizeHostID(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > MaxHostIDLength {
		return ""
	}
	for _, r := range trimmed {
		if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) || unicode.IsControl(r) {
			return ""
		}
	}
	upper := strings.ToUpper(trimmed)
	if len(upper) > MaxHostIDLength {
		return ""
	}
	return upper
}

// ConstantTimeTokenEqual compares two auth tokens in constant time regardless of length.
func ConstantTimeTokenEqual(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	sameHash := subtle.ConstantTimeCompare(ha[:], hb[:])
	sameRaw := subtle.ConstantTimeCompare([]byte(a), []byte(b))
	return (sameHash & sameRaw) == 1
}

// NewUUIDv4 generates a random RFC 4122 UUIDv4 string using crypto/rand.
func NewUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
