package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func wsURL(ts *httptest.Server, path string) string {
	return "ws" + strings.TrimPrefix(ts.URL, "http") + path
}

func makeHostAuthToken(sharedKey []byte) string {
	h := sha256.New()
	h.Write(sharedKey)
	h.Write([]byte("MacTap-Relay-HostAuth-v3"))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func makePairSlotHash(code string) string {
	sum := sha256.Sum256([]byte("MacTap-CodeSlot-v3:" + code))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

const testHealthAdminToken = "test-admin-health-token-v310"

func newTestConfig() Config {
	cfg := DefaultConfig()
	cfg.HealthAdminToken = testHealthAdminToken
	return cfg
}

func fetchHealth(t *testing.T, ts *httptest.Server) HealthResponse {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, ts.URL+"/health", nil)
	if err != nil {
		t.Fatalf("NewRequest /health failed: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+testHealthAdminToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /health failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /health status = %d, want 200", resp.StatusCode)
	}
	var h HealthResponse
	if err := json.NewDecoder(resp.Body).Decode(&h); err != nil {
		t.Fatalf("decode /health failed: %v", err)
	}
	return h
}

func waitHealth(t *testing.T, ts *httptest.Server, wantHosts, wantTunnels int) HealthResponse {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		h := fetchHealth(t, ts)
		if h.RegisteredHosts == wantHosts && h.ActiveTunnels == wantTunnels {
			return h
		}
		if time.Now().After(deadline) {
			t.Fatalf("health did not converge: got hosts=%d tunnels=%d, want hosts=%d tunnels=%d",
				h.RegisteredHosts, h.ActiveTunnels, wantHosts, wantTunnels)
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func registerHost(t *testing.T, ts *httptest.Server, hostID, authToken, slot, prevSlot string) *websocket.Conn {
	t.Helper()
	conn, _, err := websocket.DefaultDialer.Dial(wsURL(ts, "/ws/host"), nil)
	if err != nil {
		t.Fatalf("dial /ws/host failed: %v", err)
	}
	msg := HostInboundMessage{
		Type:             "host.register",
		HostID:           hostID,
		HostAuthToken:    authToken,
		PairSlotHash:     slot,
		PrevPairSlotHash: prevSlot,
		IPv6Candidates:   []string{"2001:db8::1"},
		CompanionVersion: "2.3.1",
	}
	if err := conn.WriteJSON(msg); err != nil {
		t.Fatalf("write host.register failed: %v", err)
	}
	var resp HostRegisteredResponse
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if err := conn.ReadJSON(&resp); err != nil {
		t.Fatalf("read host.registered failed: %v", err)
	}
	_ = conn.SetReadDeadline(time.Time{})
	if resp.Type != "host.registered" || !resp.OK || resp.TTLSec <= 0 {
		t.Fatalf("unexpected host.registered: %+v", resp)
	}
	return conn
}

func expectCloseCode(t *testing.T, conn *websocket.Conn, wantCode int, wantReason string) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, _, err := conn.ReadMessage()
	if err == nil {
		t.Fatalf("expected close code %d (%q), got message with nil error", wantCode, wantReason)
	}
	ce, ok := err.(*websocket.CloseError)
	if !ok {
		t.Fatalf("expected CloseError %d (%q), got %T: %v", wantCode, wantReason, err, err)
	}
	if ce.Code != wantCode || (wantReason != "" && ce.Text != wantReason) {
		t.Fatalf("got close (%d, %q), want (%d, %q)", ce.Code, ce.Text, wantCode, wantReason)
	}
}

func TestConfigFromEnvAndListenAddr(t *testing.T) {
	t.Setenv("PORT", "8080")
	t.Setenv("LISTEN_ADDR", "")
	if got := ListenAddrFromEnv(); got != ":8080" {
		t.Fatalf("ListenAddrFromEnv() = %q, want :8080", got)
	}

	t.Setenv("LISTEN_ADDR", "0.0.0.0:19000")
	if got := ListenAddrFromEnv(); got != "0.0.0.0:19000" {
		t.Fatalf("ListenAddrFromEnv() with LISTEN_ADDR = %q, want 0.0.0.0:19000", got)
	}

	t.Setenv("MAX_REGISTERED_HOSTS", "250")
	t.Setenv("MAX_ACTIVE_TUNNELS", "25")
	t.Setenv("MAX_TUNNELS_PER_HOST", "2")
	t.Setenv("MAX_TUNNEL_BYTES_PER_SEC", "1048576")
	t.Setenv("PAIR_RATE_LIMIT_PER_MIN", "6")
	t.Setenv("HOST_RATE_LIMIT_PER_MIN", "15")
	t.Setenv("TUNNEL_RATE_LIMIT_PER_MIN", "45")
	t.Setenv("HEALTH_ADMIN_TOKEN", "unit-test-bearer")
	t.Setenv("WRITE_TIMEOUT", "15s")
	t.Setenv("READ_HEADER_TIMEOUT", "5s")
	t.Setenv("TUNNEL_IDLE_TIMEOUT", "5m")
	t.Setenv("MEMORY_LIMIT_MIB", "128")
	t.Setenv("TRUST_PROXY_HEADERS", "private")

	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatalf("ConfigFromEnv() unexpected error: %v", err)
	}
	if cfg.MaxRegisteredHosts != 250 || cfg.MaxActiveTunnels != 25 || cfg.MaxTunnelsPerHost != 2 {
		t.Fatalf("unexpected limits: %+v", cfg)
	}
	if cfg.MaxTunnelBytesPerSec != 1048576 || cfg.PairRateLimitPerMin != 6 || cfg.HostRateLimitPerMin != 15 || cfg.TunnelRateLimitPerMin != 45 {
		t.Fatalf("unexpected rate limits: %+v", cfg)
	}
	if cfg.HealthAdminToken != "unit-test-bearer" {
		t.Fatalf("unexpected HealthAdminToken: %q", cfg.HealthAdminToken)
	}
	if cfg.WriteTimeout != 15*time.Second || cfg.ReadHeaderTimeout != 5*time.Second || cfg.TunnelIdleTimeout != 5*time.Minute {
		t.Fatalf("unexpected timeouts: %+v", cfg)
	}
	if cfg.MemoryLimitBytes != 128*1024*1024 || cfg.TrustProxyHeaders != "private" {
		t.Fatalf("unexpected mem/proxy config: %+v", cfg)
	}

	// Verify ClientIPWithPolicy honors private Docker proxy when policy="private".
	req := httptest.NewRequest(http.MethodGet, "/ws/pair", nil)
	req.RemoteAddr = "172.18.0.2:41234"
	req.Header.Set("X-Forwarded-For", "198.51.100.77, 172.18.0.2")
	if ip := ClientIPWithPolicy(req, "private"); ip != "198.51.100.77" {
		t.Fatalf("ClientIPWithPolicy(private) = %q, want 198.51.100.77", ip)
	}
	if ip := ClientIPWithPolicy(req, "loopback"); ip != "172.18.0.2" {
		t.Fatalf("ClientIPWithPolicy(loopback) = %q, want 172.18.0.2", ip)
	}

	// Invalid env value must fail loudly.
	t.Setenv("MAX_ACTIVE_TUNNELS", "not-a-number")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatalf("expected error on invalid MAX_ACTIVE_TUNNELS")
	}
}

func TestHealthEndpoint(t *testing.T) {
	srv := NewServer(newTestConfig())
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Public unauthenticated /health MUST be minimal (no host/tunnel/memory/uptime keys).
	pubResp, err := http.Get(ts.URL + "/health")
	if err != nil {
		t.Fatalf("public GET /health failed: %v", err)
	}
	defer pubResp.Body.Close()
	if pubResp.StatusCode != http.StatusOK {
		t.Fatalf("public GET /health status = %d, want 200", pubResp.StatusCode)
	}
	var pubMap map[string]any
	if err := json.NewDecoder(pubResp.Body).Decode(&pubMap); err != nil {
		t.Fatalf("decode public /health: %v", err)
	}
	if pubMap["ok"] != true || pubMap["service"] != ServiceName || pubMap["version"] != "3.1.0" {
		t.Fatalf("unexpected public /health payload: %+v", pubMap)
	}
	for _, hidden := range []string{"registeredHosts", "activeTunnels", "memoryAllocBytes", "uptimeSec"} {
		if _, leaked := pubMap[hidden]; leaked {
			t.Fatalf("public /health leaked private metric %q: %+v", hidden, pubMap)
		}
	}

	// 2. Wrong bearer token still receives minimal response only.
	badReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/health", nil)
	badReq.Header.Set("Authorization", "Bearer wrong-token")
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatalf("wrong-token GET /health failed: %v", err)
	}
	defer badResp.Body.Close()
	var badMap map[string]any
	if err := json.NewDecoder(badResp.Body).Decode(&badMap); err != nil {
		t.Fatalf("decode wrong-token /health: %v", err)
	}
	if _, leaked := badMap["registeredHosts"]; leaked {
		t.Fatalf("wrong-token /health leaked registeredHosts: %+v", badMap)
	}

	// 3. Valid HEALTH_ADMIN_TOKEN bearer receives detailed metrics.
	h := fetchHealth(t, ts)
	if !h.OK || h.Service != ServiceName || h.Version != Version {
		t.Fatalf("unexpected authed health response: %+v", h)
	}
	if h.RegisteredHosts != 0 || h.ActiveTunnels != 0 || h.MemoryAllocBytes == 0 {
		t.Fatalf("unexpected initial counters: %+v", h)
	}

	resp, err := http.Post(ts.URL+"/health", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /health failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /health status = %d, want 405", resp.StatusCode)
	}
}

func TestHostRegisterHeartbeatAndReplacement(t *testing.T) {
	cfg := newTestConfig()
	cfg.MaxRegisteredHosts = 2
	srv := NewServer(cfg)
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	auth1 := makeHostAuthToken([]byte("01234567890123456789012345678901"))
	host1Old := registerHost(t, ts, "host-1", auth1, makePairSlotHash("111111"), "")
	defer host1Old.Close()

	// Ping / Pong check
	if err := host1Old.WriteJSON(map[string]any{"type": "ping", "ts": int64(1734567890)}); err != nil {
		t.Fatalf("write ping failed: %v", err)
	}
	var pong PongResponse
	_ = host1Old.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err := host1Old.ReadJSON(&pong); err != nil {
		t.Fatalf("read pong failed: %v", err)
	}
	if pong.Type != "pong" || pong.TS != 1734567890 {
		t.Fatalf("unexpected pong: %+v", pong)
	}

	// Replacing same hostId closes old connection safely and keeps host registered.
	host1New := registerHost(t, ts, "host-1", auth1, makePairSlotHash("222222"), "")
	defer host1New.Close()

	expectCloseCode(t, host1Old, CloseReplaced, "replaced")
	_ = host1Old.Close()

	waitHealth(t, ts, 1, 0)

	// Second host succeeds, third hits MaxRegisteredHosts=2.
	host2 := registerHost(t, ts, "host-2", makeHostAuthToken([]byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")), "", "")
	defer host2.Close()
	waitHealth(t, ts, 2, 0)

	conn3, _, err := websocket.DefaultDialer.Dial(wsURL(ts, "/ws/host"), nil)
	if err != nil {
		t.Fatalf("dial host-3 failed: %v", err)
	}
	defer conn3.Close()
	_ = conn3.WriteJSON(HostInboundMessage{
		Type:          "host.register",
		HostID:        "host-3",
		HostAuthToken: makeHostAuthToken([]byte("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")),
	})
	expectCloseCode(t, conn3, CloseTooManyRequests, "host_limit")

	// Clean disconnect decrements registeredHosts back to 0.
	_ = host1New.Close()
	_ = host2.Close()
	waitHealth(t, ts, 0, 0)
}

func TestHostUpdateCodeAndPrevSlotGrace(t *testing.T) {
	srv := NewServer(DefaultConfig())
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	slotA := makePairSlotHash("100001")
	slotB := makePairSlotHash("200002")
	auth := makeHostAuthToken([]byte("shared-key-32-bytes-for-slot-tst"))

	hostCtrl := registerHost(t, ts, "host-slot", auth, slotA, "")
	defer hostCtrl.Close()

	// Rotate code: current=slotB, prev=slotA (10s grace window).
	if err := hostCtrl.WriteJSON(HostInboundMessage{
		Type:             "host.update_code",
		PairSlotHash:     slotB,
		PrevPairSlotHash: slotA,
	}); err != nil {
		t.Fatalf("host.update_code failed: %v", err)
	}
	if err := hostCtrl.WriteJSON(map[string]any{"type": "ping", "ts": 1}); err != nil {
		t.Fatalf("ping failed: %v", err)
	}
	var pong PongResponse
	if err := hostCtrl.ReadJSON(&pong); err != nil {
		t.Fatalf("pong failed: %v", err)
	}

	// Both slotA (prevPairSlotHash) and slotB (pairSlotHash) must trigger host.pair_incoming.
	for _, slot := range []string{slotA, slotB} {
		clientConn, _, err := websocket.DefaultDialer.Dial(
			wsURL(ts, "/ws/pair?slot="+url.QueryEscape(slot)),
			http.Header{"X-Real-IP": {"198.51.100.1"}},
		)
		if err != nil {
			t.Fatalf("dial /ws/pair failed: %v", err)
		}

		var incoming HostPairIncomingMessage
		_ = hostCtrl.SetReadDeadline(time.Now().Add(2 * time.Second))
		if err := hostCtrl.ReadJSON(&incoming); err != nil {
			t.Fatalf("read host.pair_incoming for slot failed: %v", err)
		}
		if incoming.Type != "host.pair_incoming" || incoming.SessionID == "" {
			t.Fatalf("unexpected incoming message: %+v", incoming)
		}

		pairHost, _, err := websocket.DefaultDialer.Dial(
			wsURL(ts, "/ws/pair-host?session="+url.QueryEscape(incoming.SessionID)), nil)
		if err != nil {
			t.Fatalf("dial /ws/pair-host failed: %v", err)
		}

		var hostReady, clientReady PairReadyMessage
		if err := pairHost.ReadJSON(&hostReady); err != nil {
			t.Fatalf("host pair.ready failed: %v", err)
		}
		if err := clientConn.ReadJSON(&clientReady); err != nil {
			t.Fatalf("client pair.ready failed: %v", err)
		}
		if hostReady.Type != "pair.ready" || clientReady.Type != "pair.ready" || hostReady.SessionID != incoming.SessionID {
			t.Fatalf("bad pair.ready: host=%+v client=%+v", hostReady, clientReady)
		}

		_ = pairHost.Close()
		_ = clientConn.Close()
	}

	// Disable pairing by passing empty strings.
	if err := hostCtrl.WriteJSON(HostInboundMessage{
		Type:             "host.update_code",
		PairSlotHash:     "",
		PrevPairSlotHash: "",
	}); err != nil {
		t.Fatalf("disable pairing failed: %v", err)
	}
	_ = hostCtrl.WriteJSON(map[string]any{"type": "ping", "ts": 2})
	_ = hostCtrl.ReadJSON(&pong)

	for _, slot := range []string{slotA, slotB} {
		c, _, err := websocket.DefaultDialer.Dial(
			wsURL(ts, "/ws/pair?slot="+url.QueryEscape(slot)),
			http.Header{"X-Real-IP": {"198.51.100.2"}},
		)
		if err != nil {
			t.Fatalf("dial disabled slot failed: %v", err)
		}
		expectCloseCode(t, c, CloseNotFound, "slot_not_found")
		_ = c.Close()
	}
}

func makeMTP2Frame(payload []byte) []byte {
	frame := make([]byte, 8+len(payload))
	copy(frame[0:4], "MTP2")
	binary.BigEndian.PutUint32(frame[4:8], uint32(len(payload)))
	copy(frame[8:], payload)
	return frame
}

func TestPairBinaryRelayMTP2AndRateLimit(t *testing.T) {
	srv := NewServer(DefaultConfig())
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	slot := makePairSlotHash("654321")
	auth := makeHostAuthToken([]byte("pair-test-shared-key-32-bytes!!!"))
	hostCtrl := registerHost(t, ts, "host-pair", auth, slot, "")
	defer hostCtrl.Close()

	// 1. Full MTP2 binary round-trip over /ws/pair <-> /ws/pair-host.
	clientConn, _, err := websocket.DefaultDialer.Dial(
		wsURL(ts, "/ws/pair?slot="+url.QueryEscape(slot)),
		http.Header{"X-Real-IP": {"203.0.113.10"}},
	)
	if err != nil {
		t.Fatalf("dial /ws/pair failed: %v", err)
	}
	defer clientConn.Close()

	var incoming HostPairIncomingMessage
	_ = hostCtrl.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err := hostCtrl.ReadJSON(&incoming); err != nil {
		t.Fatalf("host did not get host.pair_incoming: %v", err)
	}

	pairHost, _, err := websocket.DefaultDialer.Dial(
		wsURL(ts, "/ws/pair-host?session="+url.QueryEscape(incoming.SessionID)), nil)
	if err != nil {
		t.Fatalf("dial /ws/pair-host failed: %v", err)
	}
	defer pairHost.Close()

	var ready1, ready2 PairReadyMessage
	if err := pairHost.ReadJSON(&ready1); err != nil {
		t.Fatalf("pairHost read ready failed: %v", err)
	}
	if err := clientConn.ReadJSON(&ready2); err != nil {
		t.Fatalf("clientConn read ready failed: %v", err)
	}
	if ready1.Type != "pair.ready" || ready2.Type != "pair.ready" {
		t.Fatalf("unexpected ready messages: %+v / %+v", ready1, ready2)
	}

	reqFrame := makeMTP2Frame([]byte(`{"type":"PairingCodeRequest","device":"iPhone 16 Pro TapDesk"}`))
	respFrame := makeMTP2Frame([]byte(`{"type":"PairingCodeResponse","hostName":"Studio MacBook Pro","relayUrl":"https://relay.gettapdesk.com/"}`))

	if err := clientConn.WriteMessage(websocket.BinaryMessage, reqFrame); err != nil {
		t.Fatalf("client write MTP2 failed: %v", err)
	}
	mt, gotReq, err := pairHost.ReadMessage()
	if err != nil || mt != websocket.BinaryMessage || !bytes.Equal(gotReq, reqFrame) {
		t.Fatalf("host MTP2 mismatch: type=%d err=%v equal=%v", mt, err, bytes.Equal(gotReq, reqFrame))
	}

	if err := pairHost.WriteMessage(websocket.BinaryMessage, respFrame); err != nil {
		t.Fatalf("host write MTP2 failed: %v", err)
	}
	mt, gotResp, err := clientConn.ReadMessage()
	if err != nil || mt != websocket.BinaryMessage || !bytes.Equal(gotResp, respFrame) {
		t.Fatalf("client MTP2 mismatch: type=%d err=%v equal=%v", mt, err, bytes.Equal(gotResp, respFrame))
	}

	// 2. Single-IP 10/min rate limit enforcement.
	missingSlot := makePairSlotHash("000000")
	attackerHeaders := http.Header{"X-Real-IP": {"203.0.113.99"}}
	for i := 0; i < 10; i++ {
		c, resp, err := websocket.DefaultDialer.Dial(
			wsURL(ts, "/ws/pair?slot="+url.QueryEscape(missingSlot)),
			attackerHeaders,
		)
		if err != nil {
			status := 0
			if resp != nil {
				status = resp.StatusCode
			}
			t.Fatalf("request %d/10 should pass rate limiter, got err=%v status=%d", i+1, err, status)
		}
		expectCloseCode(t, c, CloseNotFound, "slot_not_found")
		_ = c.Close()
	}

	// 11th request from same IP must be rejected immediately with HTTP 429.
	c11, resp11, err := websocket.DefaultDialer.Dial(
		wsURL(ts, "/ws/pair?slot="+url.QueryEscape(missingSlot)),
		attackerHeaders,
	)
	if err == nil {
		_ = c11.Close()
		t.Fatalf("11th pair request from same IP should have been rate-limited")
	}
	if resp11 == nil || resp11.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected HTTP 429 on 11th pair request, got resp=%v err=%v", resp11, err)
	}

	// Different IP is unaffected.
	otherConn, _, err := websocket.DefaultDialer.Dial(
		wsURL(ts, "/ws/pair?slot="+url.QueryEscape(missingSlot)),
		http.Header{"X-Real-IP": {"203.0.113.100"}},
	)
	if err != nil {
		t.Fatalf("different IP should not be rate limited: %v", err)
	}
	expectCloseCode(t, otherConn, CloseNotFound, "slot_not_found")
	_ = otherConn.Close()
}

func TestTunnelAuthErrorsAndOffline(t *testing.T) {
	srv := NewServer(DefaultConfig())
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	auth := makeHostAuthToken([]byte("tunnel-auth-test-key-32-bytes!!!"))

	// Offline host -> 4404 host_offline.
	offlineConn, _, err := websocket.DefaultDialer.Dial(
		wsURL(ts, fmt.Sprintf("/ws/tunnel?role=client&hostId=missing&auth=%s&target=rfb", url.QueryEscape(auth))),
		nil,
	)
	if err != nil {
		t.Fatalf("dial offline host failed: %v", err)
	}
	expectCloseCode(t, offlineConn, CloseNotFound, "host_offline")
	_ = offlineConn.Close()

	// Register host online.
	hostCtrl := registerHost(t, ts, "host-auth", auth, "", "")
	defer hostCtrl.Close()

	// Wrong auth token (same length & different length) -> 4401 unauthorized.
	wrongAuthSameLen := makeHostAuthToken([]byte("wrong-auth-test-key-32-bytes!!!!"))
	for _, bad := range []string{wrongAuthSameLen, "short-bad-token"} {
		c, _, err := websocket.DefaultDialer.Dial(
			wsURL(ts, fmt.Sprintf("/ws/tunnel?role=client&hostId=host-auth&auth=%s&target=companion", url.QueryEscape(bad))),
			nil,
		)
		if err != nil {
			t.Fatalf("dial bad auth failed: %v", err)
		}
		expectCloseCode(t, c, CloseUnauthorized, "unauthorized")
		_ = c.Close()
	}

	// Invalid target -> 4400 invalid_params.
	badTarget, _, err := websocket.DefaultDialer.Dial(
		wsURL(ts, fmt.Sprintf("/ws/tunnel?role=client&hostId=host-auth&auth=%s&target=ssh", url.QueryEscape(auth))),
		nil,
	)
	if err != nil {
		t.Fatalf("dial bad target failed: %v", err)
	}
	expectCloseCode(t, badTarget, CloseBadRequest, "invalid_params")
	_ = badTarget.Close()

	// Wrong host auth when joining pending session must NOT cancel the pending session.
	clientConn, _, err := websocket.DefaultDialer.Dial(
		wsURL(ts, fmt.Sprintf("/ws/tunnel?role=client&hostId=host-auth&auth=%s&target=companion", url.QueryEscape(auth))),
		nil,
	)
	if err != nil {
		t.Fatalf("dial valid client tunnel failed: %v", err)
	}
	defer clientConn.Close()

	var incoming HostTunnelIncomingMessage
	if err := hostCtrl.ReadJSON(&incoming); err != nil {
		t.Fatalf("read host.tunnel_incoming failed: %v", err)
	}

	badHostJoin, _, err := websocket.DefaultDialer.Dial(
		wsURL(ts, fmt.Sprintf("/ws/tunnel?role=host&session=%s&auth=%s", url.QueryEscape(incoming.SessionID), url.QueryEscape(wrongAuthSameLen))),
		nil,
	)
	if err != nil {
		t.Fatalf("dial bad host join failed: %v", err)
	}
	expectCloseCode(t, badHostJoin, CloseUnauthorized, "unauthorized")
	_ = badHostJoin.Close()

	// Real host still joins and gets tunnel.ready.
	realHostJoin, _, err := websocket.DefaultDialer.Dial(
		wsURL(ts, fmt.Sprintf("/ws/tunnel?role=host&session=%s&auth=%s", url.QueryEscape(incoming.SessionID), url.QueryEscape(auth))),
		nil,
	)
	if err != nil {
		t.Fatalf("dial real host join failed: %v", err)
	}
	defer realHostJoin.Close()

	var ready TunnelReadyMessage
	if err := realHostJoin.ReadJSON(&ready); err != nil {
		t.Fatalf("host tunnel.ready failed: %v", err)
	}
	if ready.Type != "tunnel.ready" || ready.Target != "companion" || ready.SessionID != incoming.SessionID {
		t.Fatalf("unexpected tunnel.ready: %+v", ready)
	}
}

func openTunnelPair(t *testing.T, ts *httptest.Server, hostCtrl *websocket.Conn, hostID, auth, target string) (*websocket.Conn, *websocket.Conn, string) {
	t.Helper()
	clientConn, _, err := websocket.DefaultDialer.Dial(
		wsURL(ts, fmt.Sprintf("/ws/tunnel?role=client&hostId=%s&auth=%s&target=%s",
			url.QueryEscape(hostID), url.QueryEscape(auth), url.QueryEscape(target))),
		nil,
	)
	if err != nil {
		t.Fatalf("dial client tunnel failed: %v", err)
	}

	var incoming HostTunnelIncomingMessage
	_ = hostCtrl.SetReadDeadline(time.Now().Add(3 * time.Second))
	if err := hostCtrl.ReadJSON(&incoming); err != nil {
		_ = clientConn.Close()
		t.Fatalf("read host.tunnel_incoming failed: %v", err)
	}
	_ = hostCtrl.SetReadDeadline(time.Time{})
	if incoming.Type != "host.tunnel_incoming" || incoming.Target != target || incoming.SessionID == "" {
		_ = clientConn.Close()
		t.Fatalf("unexpected host.tunnel_incoming: %+v", incoming)
	}

	hostConn, _, err := websocket.DefaultDialer.Dial(
		wsURL(ts, fmt.Sprintf("/ws/tunnel?role=host&session=%s&auth=%s",
			url.QueryEscape(incoming.SessionID), url.QueryEscape(auth))),
		nil,
	)
	if err != nil {
		_ = clientConn.Close()
		t.Fatalf("dial host tunnel failed: %v", err)
	}

	var hostReady, clientReady TunnelReadyMessage
	_ = hostConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if err := hostConn.ReadJSON(&hostReady); err != nil {
		_ = clientConn.Close()
		_ = hostConn.Close()
		t.Fatalf("read host tunnel.ready failed: %v", err)
	}
	_ = hostConn.SetReadDeadline(time.Time{})

	_ = clientConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if err := clientConn.ReadJSON(&clientReady); err != nil {
		_ = clientConn.Close()
		_ = hostConn.Close()
		t.Fatalf("read client tunnel.ready failed: %v", err)
	}
	_ = clientConn.SetReadDeadline(time.Time{})

	if hostReady.Type != "tunnel.ready" || clientReady.Type != "tunnel.ready" ||
		hostReady.SessionID != incoming.SessionID || clientReady.Target != target {
		t.Fatalf("bad tunnel.ready: host=%+v client=%+v", hostReady, clientReady)
	}

	return clientConn, hostConn, incoming.SessionID
}

func TestTunnelBidirectional1MBStreamOrderAndCleanup(t *testing.T) {
	srv := NewServer(newTestConfig())
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	auth := makeHostAuthToken([]byte("1mb-stream-shared-key-32-bytes!!"))
	hostCtrl := registerHost(t, ts, "host-1mb", auth, "", "")
	defer hostCtrl.Close()

	clientConn, hostConn, _ := openTunnelPair(t, ts, hostCtrl, "host-1mb", auth, "rfb")
	waitHealth(t, ts, 1, 1)

	const totalBytes = 1024 * 1024
	const chunkSize = 64 * 1024
	c2sData := make([]byte, totalBytes)
	s2cData := make([]byte, totalBytes)
	if _, err := rand.Read(c2sData); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(s2cData); err != nil {
		t.Fatal(err)
	}
	copy(c2sData[0:], []byte("MT3E-CLIENT-FRAME-TAPDESK-START|"))
	copy(c2sData[totalBytes-32:], []byte("|MT3E-CLIENT-FRAME-TAPDESK-DONE!"))
	copy(s2cData[0:], []byte("MT3E-SERVER-FRAME-TAPDESK-START|"))
	copy(s2cData[totalBytes-32:], []byte("|MT3E-SERVER-FRAME-TAPDESK-DONE!"))

	var c2sGot, s2cGot bytes.Buffer
	errCh := make(chan error, 4)

	go func() {
		for off := 0; off < totalBytes; off += chunkSize {
			if err := clientConn.WriteMessage(websocket.BinaryMessage, c2sData[off:off+chunkSize]); err != nil {
				errCh <- fmt.Errorf("client write at %d: %w", off, err)
				return
			}
		}
		errCh <- nil
	}()

	go func() {
		for off := 0; off < totalBytes; off += chunkSize {
			if err := hostConn.WriteMessage(websocket.BinaryMessage, s2cData[off:off+chunkSize]); err != nil {
				errCh <- fmt.Errorf("host write at %d: %w", off, err)
				return
			}
		}
		errCh <- nil
	}()

	go func() {
		for c2sGot.Len() < totalBytes {
			mt, data, err := hostConn.ReadMessage()
			if err != nil {
				errCh <- fmt.Errorf("host read: %w", err)
				return
			}
			if mt != websocket.BinaryMessage {
				errCh <- fmt.Errorf("host got non-binary type %d", mt)
				return
			}
			c2sGot.Write(data)
		}
		errCh <- nil
	}()

	go func() {
		for s2cGot.Len() < totalBytes {
			mt, data, err := clientConn.ReadMessage()
			if err != nil {
				errCh <- fmt.Errorf("client read: %w", err)
				return
			}
			if mt != websocket.BinaryMessage {
				errCh <- fmt.Errorf("client got non-binary type %d", mt)
				return
			}
			s2cGot.Write(data)
		}
		errCh <- nil
	}()

	for i := 0; i < 4; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("bidirectional 1MB relay failed: %v", err)
		}
	}

	if !bytes.Equal(c2sGot.Bytes(), c2sData) {
		t.Fatalf("client->host 1MB stream mismatch (got %d bytes)", c2sGot.Len())
	}
	if !bytes.Equal(s2cGot.Bytes(), s2cData) {
		t.Fatalf("host->client 1MB stream mismatch (got %d bytes)", s2cGot.Len())
	}

	_ = clientConn.Close()
	_ = hostConn.Close()
	waitHealth(t, ts, 1, 0)
}

func TestTunnelLimitsPerHostAndGlobal(t *testing.T) {
	cfg := newTestConfig()
	cfg.MaxTunnelsPerHost = 4
	cfg.MaxActiveTunnels = 5
	srv := NewServer(cfg)
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	auth1 := makeHostAuthToken([]byte("limit-host-1-key-32-bytes!!!!!!!"))
	auth2 := makeHostAuthToken([]byte("limit-host-2-key-32-bytes!!!!!!!"))
	host1Ctrl := registerHost(t, ts, "host-lim-1", auth1, "", "")
	defer host1Ctrl.Close()
	host2Ctrl := registerHost(t, ts, "host-lim-2", auth2, "", "")
	defer host2Ctrl.Close()

	type pair struct{ c, h *websocket.Conn }
	var open []pair
	defer func() {
		for _, p := range open {
			_ = p.c.Close()
			_ = p.h.Close()
		}
	}()

	for i := 0; i < 4; i++ {
		c, h, _ := openTunnelPair(t, ts, host1Ctrl, "host-lim-1", auth1, "rfb")
		open = append(open, pair{c, h})
	}
	waitHealth(t, ts, 2, 4)

	overHost, _, err := websocket.DefaultDialer.Dial(
		wsURL(ts, fmt.Sprintf("/ws/tunnel?role=client&hostId=host-lim-1&auth=%s&target=rfb", url.QueryEscape(auth1))),
		nil,
	)
	if err != nil {
		t.Fatalf("dial over per-host limit failed: %v", err)
	}
	expectCloseCode(t, overHost, CloseTooManyRequests, "tunnel_limit")
	_ = overHost.Close()

	c5, h5, _ := openTunnelPair(t, ts, host2Ctrl, "host-lim-2", auth2, "companion")
	open = append(open, pair{c5, h5})
	waitHealth(t, ts, 2, 5)

	overGlobal, _, err := websocket.DefaultDialer.Dial(
		wsURL(ts, fmt.Sprintf("/ws/tunnel?role=client&hostId=host-lim-2&auth=%s&target=companion", url.QueryEscape(auth2))),
		nil,
	)
	if err != nil {
		t.Fatalf("dial over global limit failed: %v", err)
	}
	expectCloseCode(t, overGlobal, CloseTooManyRequests, "tunnel_limit")
	_ = overGlobal.Close()

	_ = open[0].c.Close()
	_ = open[0].h.Close()
	waitHealth(t, ts, 2, 4)

	cNew, hNew, _ := openTunnelPair(t, ts, host1Ctrl, "host-lim-1", auth1, "rfb")
	open = append(open, pair{cNew, hNew})
	waitHealth(t, ts, 2, 5)
}

func TestTunnelIdleTimeoutAndByteLimiter(t *testing.T) {
	cfg := newTestConfig()
	cfg.TunnelIdleTimeout = 220 * time.Millisecond
	srv := NewServer(cfg)
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	auth := makeHostAuthToken([]byte("idle-timeout-shared-key-32-bytes"))
	hostCtrl := registerHost(t, ts, "host-idle", auth, "", "")
	defer hostCtrl.Close()

	c1, h1, _ := openTunnelPair(t, ts, hostCtrl, "host-idle", auth, "rfb")
	for i := 0; i < 6; i++ {
		time.Sleep(60 * time.Millisecond)
		payload := []byte(fmt.Sprintf("frame-%d", i))
		if err := h1.WriteMessage(websocket.BinaryMessage, payload); err != nil {
			t.Fatalf("active frame %d write failed: %v", i, err)
		}
		_, got, err := c1.ReadMessage()
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("active frame %d read failed: err=%v got=%q", i, err, got)
		}
	}

	_ = c1.SetReadDeadline(time.Now().Add(1 * time.Second))
	_, _, err := c1.ReadMessage()
	if err == nil {
		t.Fatalf("expected idle tunnel to close automatically")
	}
	_ = c1.Close()
	_ = h1.Close()
	waitHealth(t, ts, 1, 0)

	limiter := NewByteLimiter(200 * 1024)
	ctx := context.Background()
	start := time.Now()
	for i := 0; i < 6; i++ {
		if err := limiter.Wait(ctx, 32*1024); err != nil {
			t.Fatalf("limiter.Wait failed: %v", err)
		}
	}
	elapsed := time.Since(start)
	if elapsed < 250*time.Millisecond {
		t.Fatalf("ByteLimiter did not throttle as expected: elapsed=%v", elapsed)
	}

	if !ConstantTimeTokenEqual("abc123", "abc123") {
		t.Fatalf("equal tokens must match")
	}
	if ConstantTimeTokenEqual("abc123", "abc124") || ConstantTimeTokenEqual("abc", "abcdef") || ConstantTimeTokenEqual("", "") {
		t.Fatalf("unequal or empty tokens must not match")
	}
}

func TestConcurrentHostsPairsAndTunnelsRace(t *testing.T) {
	srv := NewServer(newTestConfig())
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	const workers = 8
	var wg sync.WaitGroup
	errCh := make(chan error, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			hostID := fmt.Sprintf("race-host-%d", idx)
			auth := makeHostAuthToken([]byte(fmt.Sprintf("race-key-%02d-padded-to-32-bytes!!", idx)))
			slot := makePairSlotHash(fmt.Sprintf("%06d", 300000+idx))

			ctrl, _, err := websocket.DefaultDialer.Dial(wsURL(ts, "/ws/host"), nil)
			if err != nil {
				errCh <- fmt.Errorf("worker %d dial host: %w", idx, err)
				return
			}
			defer ctrl.Close()

			if err := ctrl.WriteJSON(HostInboundMessage{
				Type:          "host.register",
				HostID:        hostID,
				HostAuthToken: auth,
				PairSlotHash:  slot,
			}); err != nil {
				errCh <- err
				return
			}
			var regResp HostRegisteredResponse
			if err := ctrl.ReadJSON(&regResp); err != nil {
				errCh <- err
				return
			}

			pairClient, _, err := websocket.DefaultDialer.Dial(
				wsURL(ts, "/ws/pair?slot="+url.QueryEscape(slot)),
				http.Header{"X-Real-IP": {fmt.Sprintf("198.51.100.%d", 10+idx)}},
			)
			if err != nil {
				errCh <- fmt.Errorf("worker %d dial pair: %w", idx, err)
				return
			}
			var pIn HostPairIncomingMessage
			if err := ctrl.ReadJSON(&pIn); err != nil {
				_ = pairClient.Close()
				errCh <- err
				return
			}
			pairHost, _, err := websocket.DefaultDialer.Dial(
				wsURL(ts, "/ws/pair-host?session="+url.QueryEscape(pIn.SessionID)), nil)
			if err != nil {
				_ = pairClient.Close()
				errCh <- err
				return
			}
			var pr1, pr2 PairReadyMessage
			_ = pairHost.ReadJSON(&pr1)
			_ = pairClient.ReadJSON(&pr2)

			msg := makeMTP2Frame([]byte(fmt.Sprintf("pair-worker-%d", idx)))
			_ = pairClient.WriteMessage(websocket.BinaryMessage, msg)
			_, got, err := pairHost.ReadMessage()
			if err != nil || !bytes.Equal(got, msg) {
				_ = pairClient.Close()
				_ = pairHost.Close()
				errCh <- fmt.Errorf("worker %d pair payload mismatch: %v", idx, err)
				return
			}
			_ = pairClient.Close()
			_ = pairHost.Close()

			tunClient, _, err := websocket.DefaultDialer.Dial(
				wsURL(ts, fmt.Sprintf("/ws/tunnel?role=client&hostId=%s&auth=%s&target=companion",
					url.QueryEscape(hostID), url.QueryEscape(auth))),
				nil,
			)
			if err != nil {
				errCh <- err
				return
			}
			var tIn HostTunnelIncomingMessage
			if err := ctrl.ReadJSON(&tIn); err != nil {
				_ = tunClient.Close()
				errCh <- err
				return
			}
			tunHost, _, err := websocket.DefaultDialer.Dial(
				wsURL(ts, fmt.Sprintf("/ws/tunnel?role=host&session=%s&auth=%s",
					url.QueryEscape(tIn.SessionID), url.QueryEscape(auth))),
				nil,
			)
			if err != nil {
				_ = tunClient.Close()
				errCh <- err
				return
			}
			var tr1, tr2 TunnelReadyMessage
			_ = tunHost.ReadJSON(&tr1)
			_ = tunClient.ReadJSON(&tr2)

			blob := bytes.Repeat([]byte{byte(idx + 1)}, 16*1024)
			_ = tunClient.WriteMessage(websocket.BinaryMessage, blob)
			_, gotBlob, err := tunHost.ReadMessage()
			if err != nil || !bytes.Equal(gotBlob, blob) {
				_ = tunClient.Close()
				_ = tunHost.Close()
				errCh <- fmt.Errorf("worker %d tunnel payload mismatch: %v", idx, err)
				return
			}
			_ = tunClient.Close()
			_ = tunHost.Close()
		}(i)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent race worker failed: %v", err)
		}
	}

	waitHealth(t, ts, 0, 0)
}

func TestHostAndTunnelFloodRateLimit(t *testing.T) {
	cfg := newTestConfig()
	cfg.HostRateLimitPerMin = 3
	cfg.TunnelRateLimitPerMin = 4
	srv := NewServer(cfg)
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. /ws/host flood from single IP gets HTTP 429 on 4th connection.
	attackerHdr := http.Header{"X-Real-IP": {"198.51.100.55"}}
	for i := 0; i < 3; i++ {
		c, resp, err := websocket.DefaultDialer.Dial(wsURL(ts, "/ws/host"), attackerHdr)
		if err != nil {
			status := 0
			if resp != nil {
				status = resp.StatusCode
			}
			t.Fatalf("/ws/host %d/3 should pass, got err=%v status=%d", i+1, err, status)
		}
		_ = c.Close()
	}
	c4, resp4, err := websocket.DefaultDialer.Dial(wsURL(ts, "/ws/host"), attackerHdr)
	if err == nil {
		_ = c4.Close()
		t.Fatalf("4th /ws/host from same IP should be rate-limited")
	}
	if resp4 == nil || resp4.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected HTTP 429 on /ws/host flood, got resp=%v err=%v", resp4, err)
	}
	// Different IP is unaffected.
	otherHost, _, err := websocket.DefaultDialer.Dial(wsURL(ts, "/ws/host"), http.Header{"X-Real-IP": {"198.51.100.56"}})
	if err != nil {
		t.Fatalf("different IP /ws/host should not be limited: %v", err)
	}
	_ = otherHost.Close()

	// 2. /ws/tunnel flood from single IP gets HTTP 429 on 5th connection.
	probeHdr := http.Header{"X-Real-IP": {"198.51.100.77"}}
	for i := 0; i < 4; i++ {
		c, resp, err := websocket.DefaultDialer.Dial(
			wsURL(ts, "/ws/tunnel?role=client&hostId=missing&auth=bad&target=rfb"),
			probeHdr,
		)
		if err != nil {
			status := 0
			if resp != nil {
				status = resp.StatusCode
			}
			t.Fatalf("/ws/tunnel %d/4 should pass rate limit, got err=%v status=%d", i+1, err, status)
		}
		expectCloseCode(t, c, CloseNotFound, "host_offline")
		_ = c.Close()
	}
	t5, resp5, err := websocket.DefaultDialer.Dial(
		wsURL(ts, "/ws/tunnel?role=client&hostId=missing&auth=bad&target=rfb"),
		probeHdr,
	)
	if err == nil {
		_ = t5.Close()
		t.Fatalf("5th /ws/tunnel from same IP should be rate-limited")
	}
	if resp5 == nil || resp5.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected HTTP 429 on /ws/tunnel flood, got resp=%v err=%v", resp5, err)
	}
}

func TestTunnelBandwidthCapLiveThrottle(t *testing.T) {
	cfg := newTestConfig()
	cfg.MaxTunnelBytesPerSec = 160 * 1024 // 160 KiB/s
	srv := NewServer(cfg)
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	auth := makeHostAuthToken([]byte("bw-cap-test-shared-key-32-bytes!"))
	hostCtrl := registerHost(t, ts, "host-bw", auth, "", "")
	defer hostCtrl.Close()

	c, h, _ := openTunnelPair(t, ts, hostCtrl, "host-bw", auth, "rfb")
	defer c.Close()
	defer h.Close()

	// Send 192 KiB (6 x 32 KiB) at 160 KiB/s (with 500ms burst = 80 KiB -> ~700ms minimum).
	chunk := bytes.Repeat([]byte{0x5A}, 32*1024)
	start := time.Now()
	errCh := make(chan error, 1)
	go func() {
		for i := 0; i < 6; i++ {
			if err := h.WriteMessage(websocket.BinaryMessage, chunk); err != nil {
				errCh <- err
				return
			}
		}
		errCh <- nil
	}()

	gotBytes := 0
	for gotBytes < 6*32*1024 {
		mt, data, err := c.ReadMessage()
		if err != nil || mt != websocket.BinaryMessage {
			t.Fatalf("read throttled frame failed: mt=%d err=%v", mt, err)
		}
		gotBytes += len(data)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("write throttled frames failed: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed < 350*time.Millisecond {
		t.Fatalf("live tunnel did not enforce MaxTunnelBytesPerSec: transferred %dB in %v", gotBytes, elapsed)
	}
}

func TestNormalizeHostIDValidation(t *testing.T) {
	lower := "550e8400-e29b-41d4-a716-446655440000"
	upper := "550E8400-E29B-41D4-A716-446655440000"
	mixed := "  550e8400-E29B-41d4-A716-446655440000 \t "

	if got := NormalizeHostID(lower); got != upper {
		t.Fatalf("NormalizeHostID(lower) = %q, want %q", got, upper)
	}
	if got := NormalizeHostID(upper); got != upper {
		t.Fatalf("NormalizeHostID(upper) = %q, want %q", got, upper)
	}
	if got := NormalizeHostID(mixed); got != upper {
		t.Fatalf("NormalizeHostID(mixed) = %q, want %q", got, upper)
	}

	invalidCases := []string{
		"",
		"   \t\r\n ",
		"host with space",
		"host\nid",
		"host\x00id",
		"abc\u0080def",
		"abc\u0085def",
		"abc\u0090def",
		"abc\u009fdef",
		strings.Repeat("a", MaxHostIDLength+1),
		strings.Repeat("ɐ", 64), // 128 UTF-8 bytes before uppercasing -> 192 bytes after strings.ToUpper
		strings.Repeat("ɐ", 43), // 86 UTF-8 bytes before uppercasing -> 129 bytes after strings.ToUpper
	}
	for _, raw := range invalidCases {
		if got := NormalizeHostID(raw); got != "" {
			t.Fatalf("NormalizeHostID(%q) = %q, want empty string", raw, got)
		}
	}
	maxValid := strings.Repeat("a", MaxHostIDLength)
	if got := NormalizeHostID(maxValid); got != strings.ToUpper(maxValid) {
		t.Fatalf("NormalizeHostID(maxValid) length = %d, want %d", len(got), MaxHostIDLength)
	}
	expandingValid := strings.Repeat("ɐ", 42) // 84 bytes -> 126 bytes after strings.ToUpper (<= 128)
	if got := NormalizeHostID(expandingValid); len(got) != 126 {
		t.Fatalf("NormalizeHostID(expandingValid) length = %d, want 126", len(got))
	}

	// Idempotency: NormalizeHostID(NormalizeHostID(x)) == NormalizeHostID(x) across all vectors.
	idempotencyVectors := append(
		[]string{lower, upper, mixed, maxValid, expandingValid, "my-Mac_Host.01:lab"},
		invalidCases...,
	)
	for _, raw := range idempotencyVectors {
		once := NormalizeHostID(raw)
		if len(once) > MaxHostIDLength {
			t.Fatalf("NormalizeHostID(%q) exceeded MaxHostIDLength: %d", raw, len(once))
		}
		if twice := NormalizeHostID(once); twice != once {
			t.Fatalf("NormalizeHostID not idempotent for %q: once=%q twice=%q", raw, once, twice)
		}
	}
}

func TestHostIDCaseInsensitiveMatrixAndGuards(t *testing.T) {
	cfg := newTestConfig()
	cfg.MaxTunnelsPerHost = 2
	srv := NewServer(cfg)
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	lowerUUID := "550e8400-e29b-41d4-a716-446655440000"
	upperUUID := strings.ToUpper(lowerUUID)
	mixedHost := "550e8400-E29B-41d4-A716-446655440000"
	mixedClient := "550E8400-e29b-41D4-a716-446655440000"
	auth := makeHostAuthToken([]byte("case-matrix-shared-key-32-bytes!"))

	matrix := []struct {
		name     string
		hostID   string
		clientID string
	}{
		{name: "lower host + UPPER client (Win 1.1.0 + iOS)", hostID: lowerUUID, clientID: upperUUID},
		{name: "UPPER host + lower client", hostID: upperUUID, clientID: lowerUUID},
		{name: "mixed host + mixed client", hostID: mixedHost, clientID: mixedClient},
		{name: "UPPER host + UPPER client (Mac + iOS)", hostID: upperUUID, clientID: upperUUID},
	}

	for _, tc := range matrix {
		t.Run(tc.name, func(t *testing.T) {
			hostCtrl := registerHost(t, ts, tc.hostID, auth, "", "")
			c, h, _ := openTunnelPair(t, ts, hostCtrl, tc.clientID, auth, "rfb")

			payload := []byte("MT3E-CASE-CHECK-" + tc.name)
			if err := c.WriteMessage(websocket.BinaryMessage, payload); err != nil {
				t.Fatalf("client write failed: %v", err)
			}
			mt, got, err := h.ReadMessage()
			if err != nil || mt != websocket.BinaryMessage || !bytes.Equal(got, payload) {
				t.Fatalf("host read mismatch: mt=%d err=%v got=%q", mt, err, got)
			}

			_ = c.Close()
			_ = h.Close()
			_ = hostCtrl.Close()
			waitHealth(t, ts, 0, 0)
		})
	}

	// Empty / whitespace / invalid / C1-control / Unicode-expanding hostId still rejected on /ws/host and /ws/tunnel.
	for _, badID := range []string{
		"",
		"   ",
		"bad host",
		"bad\nid",
		"abc\u0085def",
		"abc\u0090def",
		strings.Repeat("z", MaxHostIDLength+1),
		strings.Repeat("ɐ", 64),
	} {
		hc, _, err := websocket.DefaultDialer.Dial(wsURL(ts, "/ws/host"), nil)
		if err != nil {
			t.Fatalf("dial /ws/host failed: %v", err)
		}
		_ = hc.WriteJSON(HostInboundMessage{
			Type:          "host.register",
			HostID:        badID,
			HostAuthToken: auth,
		})
		expectCloseCode(t, hc, CloseBadRequest, "invalid_register")
		_ = hc.Close()

		tc, _, err := websocket.DefaultDialer.Dial(
			wsURL(ts, fmt.Sprintf("/ws/tunnel?role=client&hostId=%s&auth=%s&target=rfb",
				url.QueryEscape(badID), url.QueryEscape(auth))),
			nil,
		)
		if err != nil {
			t.Fatalf("dial /ws/tunnel with bad hostId failed: %v", err)
		}
		expectCloseCode(t, tc, CloseBadRequest, "invalid_params")
		_ = tc.Close()
	}

	// Case-insensitive host replacement: lowercase host replaced by UPPERCASE host closes old with 4000.
	hostLower := registerHost(t, ts, lowerUUID, auth, "", "")
	defer hostLower.Close()
	hostUpper := registerHost(t, ts, upperUUID, auth, "", "")
	defer hostUpper.Close()
	expectCloseCode(t, hostLower, CloseReplaced, "replaced")
	waitHealth(t, ts, 1, 0)

	// Per-host tunnel limit (MaxTunnelsPerHost=2) enforced across mixed case.
	c1, h1, _ := openTunnelPair(t, ts, hostUpper, lowerUUID, auth, "rfb")
	defer c1.Close()
	defer h1.Close()
	c2, h2, _ := openTunnelPair(t, ts, hostUpper, upperUUID, auth, "companion")
	defer c2.Close()
	defer h2.Close()
	waitHealth(t, ts, 1, 2)

	over, _, err := websocket.DefaultDialer.Dial(
		wsURL(ts, fmt.Sprintf("/ws/tunnel?role=client&hostId=%s&auth=%s&target=rfb",
			url.QueryEscape(mixedClient), url.QueryEscape(auth))),
		nil,
	)
	if err != nil {
		t.Fatalf("dial over per-host limit failed: %v", err)
	}
	expectCloseCode(t, over, CloseTooManyRequests, "tunnel_limit")
	_ = over.Close()
}
