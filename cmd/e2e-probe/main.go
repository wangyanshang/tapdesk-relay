package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"github.com/wangyanshang/tapdesk-relay/relay"
)

func getHealth(httpBase string) (relay.HealthResponse, error) {
	resp, err := http.Get(httpBase + "/health")
	if err != nil {
		return relay.HealthResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return relay.HealthResponse{}, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	var h relay.HealthResponse
	if err := json.NewDecoder(resp.Body).Decode(&h); err != nil {
		return relay.HealthResponse{}, err
	}
	return h, nil
}

func makeAuthToken(sharedKey []byte) string {
	h := sha256.New()
	h.Write(sharedKey)
	h.Write([]byte("MacTap-Relay-HostAuth-v3"))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func makeSlotHash(code string) string {
	sum := sha256.Sum256([]byte("MacTap-CodeSlot-v3:" + code))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func makeMTP2(payload []byte) []byte {
	b := make([]byte, 8+len(payload))
	copy(b[0:4], "MTP2")
	binary.BigEndian.PutUint32(b[4:8], uint32(len(payload)))
	copy(b[8:], payload)
	return b
}

func main() {
	baseFlag := flag.String("base", "http://127.0.0.1:18910", "Relay HTTP(S) base URL without trailing slash")
	flag.Parse()

	httpBase := strings.TrimRight(*baseFlag, "/")
	wsBase := strings.Replace(httpBase, "https://", "wss://", 1)
	wsBase = strings.Replace(wsBase, "http://", "ws://", 1)

	log.SetFlags(log.Ltime | log.Lmicroseconds)

	// 0. Baseline health check
	h0, err := getHealth(httpBase)
	if err != nil {
		log.Fatalf("[FAIL] baseline /health: %v", err)
	}
	log.Printf("[PASS] 0. Baseline GET %s/health -> ok=%v service=%s version=%s hosts=%d tunnels=%d memAlloc=%dB uptime=%ds",
		httpBase, h0.OK, h0.Service, h0.Version, h0.RegisteredHosts, h0.ActiveTunnels, h0.MemoryAllocBytes, h0.UptimeSec)

	// Generate ephemeral probe credentials (never persisted)
	hostID, err := relay.NewUUIDv4()
	if err != nil {
		log.Fatal(err)
	}
	sharedKey := make([]byte, 32)
	_, _ = rand.Read(sharedKey)
	authToken := makeAuthToken(sharedKey)
	slot1 := makeSlotHash("847291")
	slot2 := makeSlotHash("395104")

	// 1. Host connects to /ws/host, registers, verifies ping/pong & host.update_code
	t0 := time.Now()
	hostCtrl, _, err := websocket.DefaultDialer.Dial(wsBase+"/ws/host", nil)
	if err != nil {
		log.Fatalf("[FAIL] dial /ws/host: %v", err)
	}
	defer hostCtrl.Close()

	if err := hostCtrl.WriteJSON(relay.HostInboundMessage{
		Type:             "host.register",
		HostID:           hostID,
		HostAuthToken:    authToken,
		PairSlotHash:     slot1,
		CompanionVersion: "2.3.1-probe",
	}); err != nil {
		log.Fatalf("[FAIL] write host.register: %v", err)
	}
	var regResp relay.HostRegisteredResponse
	_ = hostCtrl.SetReadDeadline(time.Now().Add(10 * time.Second))
	if err := hostCtrl.ReadJSON(&regResp); err != nil {
		log.Fatalf("[FAIL] read host.registered: %v", err)
	}
	if !regResp.OK || regResp.Type != "host.registered" || regResp.TTLSec <= 0 {
		log.Fatalf("[FAIL] bad host.registered: %+v", regResp)
	}
	log.Printf("[PASS] 1. Host /ws/host registered (hostId=%s, ttlSec=%d, rtt=%v)", hostID, regResp.TTLSec, time.Since(t0).Round(time.Millisecond))

	pingTS := time.Now().Unix()
	if err := hostCtrl.WriteJSON(map[string]any{"type": "ping", "ts": pingTS}); err != nil {
		log.Fatalf("[FAIL] write ping: %v", err)
	}
	var pong relay.PongResponse
	if err := hostCtrl.ReadJSON(&pong); err != nil || pong.Type != "pong" || pong.TS != pingTS {
		log.Fatalf("[FAIL] pong mismatch: %+v err=%v", pong, err)
	}
	log.Printf("[PASS] 1b. Host ping/pong echoed ts=%d", pong.TS)

	if err := hostCtrl.WriteJSON(relay.HostInboundMessage{
		Type:             "host.update_code",
		PairSlotHash:     slot2,
		PrevPairSlotHash: slot1,
	}); err != nil {
		log.Fatalf("[FAIL] write host.update_code: %v", err)
	}
	_ = hostCtrl.WriteJSON(map[string]any{"type": "ping", "ts": pingTS + 1})
	_ = hostCtrl.ReadJSON(&pong)
	log.Printf("[PASS] 1c. Host host.update_code applied (current=slot2, grace=slot1)")

	// 2. Client connects to /ws/pair?slot=slot2 -> Host joins /ws/pair-host -> MTP2 binary round-trip
	tPair := time.Now()
	pairClient, _, err := websocket.DefaultDialer.Dial(wsBase+"/ws/pair?slot="+url.QueryEscape(slot2), nil)
	if err != nil {
		log.Fatalf("[FAIL] dial /ws/pair: %v", err)
	}
	var pairIn relay.HostPairIncomingMessage
	_ = hostCtrl.SetReadDeadline(time.Now().Add(10 * time.Second))
	if err := hostCtrl.ReadJSON(&pairIn); err != nil || pairIn.Type != "host.pair_incoming" || pairIn.SessionID == "" {
		log.Fatalf("[FAIL] read host.pair_incoming: %+v err=%v", pairIn, err)
	}

	pairHost, _, err := websocket.DefaultDialer.Dial(wsBase+"/ws/pair-host?session="+url.QueryEscape(pairIn.SessionID), nil)
	if err != nil {
		log.Fatalf("[FAIL] dial /ws/pair-host: %v", err)
	}

	var prH, prC relay.PairReadyMessage
	_ = pairHost.SetReadDeadline(time.Now().Add(10 * time.Second))
	_ = pairClient.SetReadDeadline(time.Now().Add(10 * time.Second))
	if err := pairHost.ReadJSON(&prH); err != nil {
		log.Fatalf("[FAIL] pairHost ready: %v", err)
	}
	if err := pairClient.ReadJSON(&prC); err != nil {
		log.Fatalf("[FAIL] pairClient ready: %v", err)
	}
	if prH.Type != "pair.ready" || prC.Type != "pair.ready" || prH.SessionID != pairIn.SessionID {
		log.Fatalf("[FAIL] pair.ready mismatch: host=%+v client=%+v", prH, prC)
	}

	c2m := makeMTP2([]byte(`{"type":"PairingCodeRequest","probe":"tapdesk-e2e-pair-probe"}`))
	m2c := makeMTP2([]byte(`{"type":"PairingCodeResponse","ok":true,"relayUrl":"` + httpBase + `/"}`))
	if err := pairClient.WriteMessage(websocket.BinaryMessage, c2m); err != nil {
		log.Fatalf("[FAIL] pairClient write MTP2: %v", err)
	}
	mt, gotC2M, err := pairHost.ReadMessage()
	if err != nil || mt != websocket.BinaryMessage || !bytes.Equal(gotC2M, c2m) {
		log.Fatalf("[FAIL] pairHost MTP2 mismatch: mt=%d err=%v", mt, err)
	}
	if err := pairHost.WriteMessage(websocket.BinaryMessage, m2c); err != nil {
		log.Fatalf("[FAIL] pairHost write MTP2: %v", err)
	}
	mt, gotM2C, err := pairClient.ReadMessage()
	if err != nil || mt != websocket.BinaryMessage || !bytes.Equal(gotM2C, m2c) {
		log.Fatalf("[FAIL] pairClient MTP2 mismatch: mt=%d err=%v", mt, err)
	}
	_ = pairClient.Close()
	_ = pairHost.Close()
	log.Printf("[PASS] 2. /ws/pair <-> /ws/pair-host MTP2 binary round-trip lossless (%dB/%dB, elapsed=%v)",
		len(c2m), len(m2c), time.Since(tPair).Round(time.Millisecond))

	// 3a. Verify unauthorized tunnel request returns Close 4401
	badAuth := makeAuthToken([]byte("wrong-key-32-bytes-for-4401-test"))
	badConn, _, err := websocket.DefaultDialer.Dial(
		fmt.Sprintf("%s/ws/tunnel?role=client&hostId=%s&auth=%s&target=rfb",
			wsBase, url.QueryEscape(hostID), url.QueryEscape(badAuth)),
		nil,
	)
	if err != nil {
		log.Fatalf("[FAIL] dial badAuth tunnel: %v", err)
	}
	_ = badConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _, badErr := badConn.ReadMessage()
	ce, ok := badErr.(*websocket.CloseError)
	if !ok || ce.Code != relay.CloseUnauthorized || ce.Text != "unauthorized" {
		log.Fatalf("[FAIL] expected Close 4401 unauthorized, got %v", badErr)
	}
	_ = badConn.Close()
	log.Printf("[PASS] 3a. /ws/tunnel rejected bad auth with exact Close %d (%q)", ce.Code, ce.Text)

	// 3b. Bidirectional 256 KiB binary stream test
	tTun := time.Now()
	tunClient, _, err := websocket.DefaultDialer.Dial(
		fmt.Sprintf("%s/ws/tunnel?role=client&hostId=%s&auth=%s&target=rfb",
			wsBase, url.QueryEscape(hostID), url.QueryEscape(authToken)),
		nil,
	)
	if err != nil {
		log.Fatalf("[FAIL] dial client tunnel: %v", err)
	}
	var tunIn relay.HostTunnelIncomingMessage
	_ = hostCtrl.SetReadDeadline(time.Now().Add(10 * time.Second))
	if err := hostCtrl.ReadJSON(&tunIn); err != nil || tunIn.Type != "host.tunnel_incoming" || tunIn.Target != "rfb" {
		log.Fatalf("[FAIL] read host.tunnel_incoming: %+v err=%v", tunIn, err)
	}
	tunHost, _, err := websocket.DefaultDialer.Dial(
		fmt.Sprintf("%s/ws/tunnel?role=host&session=%s&auth=%s",
			wsBase, url.QueryEscape(tunIn.SessionID), url.QueryEscape(authToken)),
		nil,
	)
	if err != nil {
		log.Fatalf("[FAIL] dial host tunnel: %v", err)
	}

	var trH, trC relay.TunnelReadyMessage
	_ = tunHost.SetReadDeadline(time.Now().Add(10 * time.Second))
	_ = tunClient.SetReadDeadline(time.Now().Add(10 * time.Second))
	if err := tunHost.ReadJSON(&trH); err != nil {
		log.Fatalf("[FAIL] tunHost ready: %v", err)
	}
	if err := tunClient.ReadJSON(&trC); err != nil {
		log.Fatalf("[FAIL] tunClient ready: %v", err)
	}
	if trH.Type != "tunnel.ready" || trC.Type != "tunnel.ready" || trC.Target != "rfb" {
		log.Fatalf("[FAIL] tunnel.ready mismatch: host=%+v client=%+v", trH, trC)
	}

	const payloadSize = 256 * 1024
	const chunkSize = 32 * 1024
	c2h := make([]byte, payloadSize)
	h2c := make([]byte, payloadSize)
	_, _ = rand.Read(c2h)
	_, _ = rand.Read(h2c)
	copy(c2h[0:], []byte("MT3E-PROBE-C2S-TAPDESK|"))
	copy(h2c[0:], []byte("MT3E-PROBE-S2C-TAPDESK|"))

	var gotC2H, gotH2C bytes.Buffer
	errCh := make(chan error, 4)

	go func() {
		for off := 0; off < payloadSize; off += chunkSize {
			if err := tunClient.WriteMessage(websocket.BinaryMessage, c2h[off:off+chunkSize]); err != nil {
				errCh <- err
				return
			}
		}
		errCh <- nil
	}()
	go func() {
		for off := 0; off < payloadSize; off += chunkSize {
			if err := tunHost.WriteMessage(websocket.BinaryMessage, h2c[off:off+chunkSize]); err != nil {
				errCh <- err
				return
			}
		}
		errCh <- nil
	}()
	go func() {
		_ = tunHost.SetReadDeadline(time.Now().Add(20 * time.Second))
		for gotC2H.Len() < payloadSize {
			mt, d, err := tunHost.ReadMessage()
			if err != nil {
				errCh <- err
				return
			}
			if mt != websocket.BinaryMessage {
				errCh <- fmt.Errorf("non-binary msg %d", mt)
				return
			}
			gotC2H.Write(d)
		}
		errCh <- nil
	}()
	go func() {
		_ = tunClient.SetReadDeadline(time.Now().Add(20 * time.Second))
		for gotH2C.Len() < payloadSize {
			mt, d, err := tunClient.ReadMessage()
			if err != nil {
				errCh <- err
				return
			}
			if mt != websocket.BinaryMessage {
				errCh <- fmt.Errorf("non-binary msg %d", mt)
				return
			}
			gotH2C.Write(d)
		}
		errCh <- nil
	}()

	for i := 0; i < 4; i++ {
		if err := <-errCh; err != nil {
			log.Fatalf("[FAIL] tunnel binary relay error: %v", err)
		}
	}
	if !bytes.Equal(gotC2H.Bytes(), c2h) || !bytes.Equal(gotH2C.Bytes(), h2c) {
		log.Fatalf("[FAIL] tunnel binary byte mismatch")
	}
	sumC2H := sha256.Sum256(gotC2H.Bytes())
	sumH2C := sha256.Sum256(gotH2C.Bytes())
	log.Printf("[PASS] 3b. /ws/tunnel bidirectional 256KiB x 2 lossless (elapsed=%v, sha256_c2h=%s, sha256_h2c=%s)",
		time.Since(tTun).Round(time.Millisecond),
		hex.EncodeToString(sumC2H[:8]),
		hex.EncodeToString(sumH2C[:8]),
	)

	// 4. Cleanup
	_ = tunClient.Close()
	_ = tunHost.Close()
	_ = hostCtrl.Close()
	log.Printf("[PASS] 4. Probe completed cleanly.")
}
