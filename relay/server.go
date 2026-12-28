package relay

import (
	"context"
	"encoding/json"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

type hostConn struct {
	hostID           string
	hostAuthToken    string
	pairSlotHash     string
	prevPairSlotHash string
	ipv6Candidates   []string
	companionVersion string
	conn             *safeConn
}

type pendingPair struct {
	sessionID string
	hostID    string
	hostCh    chan *safeConn
	done      chan struct{}
}

type pendingTunnel struct {
	sessionID     string
	hostID        string
	hostAuthToken string
	target        string
	hostCh        chan *safeConn
	done          chan struct{}
}

// Server implements the zero-knowledge TapDesk Relay Protocol v3 signaling & binary relay server.
type Server struct {
	cfg       Config
	startTime time.Time
	upgrader  websocket.Upgrader
	pairRL    *IPRateLimiter
	hostRL    *IPRateLimiter
	tunnelRL  *IPRateLimiter

	ctx    context.Context
	cancel context.CancelFunc

	mu               sync.Mutex
	hosts            map[string]*hostConn
	currentSlots     map[string]map[*hostConn]struct{}
	prevSlots        map[string]map[*hostConn]struct{}
	pendingPairs     map[string]*pendingPair
	pendingTunnels   map[string]*pendingTunnel
	totalTunnels     int
	hostTunnelCounts map[string]int

	activeTunnels atomic.Int64
}

// NewServer creates a new tapdesk-relay server with the provided Config.
func NewServer(cfg Config) *Server {
	cfg = cfg.withDefaults()
	ctx, cancel := context.WithCancel(context.Background())
	return &Server{
		cfg:       cfg,
		startTime: time.Now(),
		upgrader: websocket.Upgrader{
			ReadBufferSize:  32 * 1024,
			WriteBufferSize: 32 * 1024,
			CheckOrigin: func(r *http.Request) bool {
				return true
			},
		},
		pairRL:           NewIPRateLimiter(cfg.PairRateLimitPerMin, time.Minute),
		hostRL:           NewIPRateLimiter(cfg.HostRateLimitPerMin, time.Minute),
		tunnelRL:         NewIPRateLimiter(cfg.TunnelRateLimitPerMin, time.Minute),
		ctx:              ctx,
		cancel:           cancel,
		hosts:            make(map[string]*hostConn),
		currentSlots:     make(map[string]map[*hostConn]struct{}),
		prevSlots:        make(map[string]map[*hostConn]struct{}),
		pendingPairs:     make(map[string]*pendingPair),
		pendingTunnels:   make(map[string]*pendingTunnel),
		hostTunnelCounts: make(map[string]int),
	}
}

// Close cancels all active relays and closes all registered host control connections.
func (s *Server) Close() {
	s.cancel()
	s.mu.Lock()
	conns := make([]*safeConn, 0, len(s.hosts))
	for _, hc := range s.hosts {
		conns = append(conns, hc.conn)
	}
	s.mu.Unlock()
	for _, c := range conns {
		c.CloseWithCode(websocket.CloseGoingAway, "server_shutdown")
	}
}

// Handler returns the HTTP handler serving all TapDesk Relay Protocol v3 routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("/ws/host", s.handleWSHost)
	mux.HandleFunc("/ws/pair", s.handleWSPairClient)
	mux.HandleFunc("/ws/pair-host", s.handleWSPairHost)
	mux.HandleFunc("/ws/tunnel", s.handleWSTunnel)
	return mux
}

func writeRateLimited(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Retry-After", "60")
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = w.Write([]byte(`{"ok":false,"error":"rate_limited"}`))
}

func (s *Server) isHealthAdminAuthorized(r *http.Request) bool {
	if s.cfg.HealthAdminToken == "" {
		return false
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) < 7 || !strings.EqualFold(auth[:7], "bearer ") {
		return false
	}
	token := strings.TrimSpace(auth[7:])
	return ConstantTimeTokenEqual(token, s.cfg.HealthAdminToken)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}

	if !s.isHealthAdminAuthorized(r) {
		_ = json.NewEncoder(w).Encode(MinimalHealthResponse{
			OK:      true,
			Service: ServiceName,
			Version: Version,
		})
		return
	}

	s.mu.Lock()
	hostCount := len(s.hosts)
	s.mu.Unlock()

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	resp := HealthResponse{
		OK:               true,
		Service:          ServiceName,
		Version:          Version,
		RegisteredHosts:  hostCount,
		ActiveTunnels:    int(s.activeTunnels.Load()),
		MemoryAllocBytes: ms.Alloc,
		UptimeSec:        int64(time.Since(s.startTime).Seconds()),
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) handleWSHost(w http.ResponseWriter, r *http.Request) {
	if !s.hostRL.Allow(ClientIPWithPolicy(r, s.cfg.TrustProxyHeaders)) {
		writeRateLimited(w)
		return
	}
	rawConn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	sc := newSafeConn(rawConn)
	defer sc.Close()

	rawConn.SetReadLimit(s.cfg.MaxControlTextBytes)
	rawConn.SetPingHandler(func(appData string) error {
		_ = rawConn.SetReadDeadline(time.Now().Add(s.cfg.HostHeartbeatTimeout))
		sc.writeMu.Lock()
		err := rawConn.WriteControl(websocket.PongMessage, []byte(appData), time.Now().Add(5*time.Second))
		sc.writeMu.Unlock()
		return err
	})
	rawConn.SetPongHandler(func(string) error {
		_ = rawConn.SetReadDeadline(time.Now().Add(s.cfg.HostHeartbeatTimeout))
		return nil
	})

	// First frame must be host.register within HostRegisterTimeout.
	_ = rawConn.SetReadDeadline(time.Now().Add(s.cfg.HostRegisterTimeout))
	msgType, payload, err := rawConn.ReadMessage()
	if err != nil || msgType != websocket.TextMessage {
		sc.CloseWithCode(CloseBadRequest, "invalid_register")
		return
	}

	var reg HostInboundMessage
	if err := json.Unmarshal(payload, &reg); err != nil || reg.Type != "host.register" || reg.HostAuthToken == "" {
		sc.CloseWithCode(CloseBadRequest, "invalid_register")
		return
	}
	hostID := NormalizeHostID(reg.HostID)
	if hostID == "" {
		sc.CloseWithCode(CloseBadRequest, "invalid_register")
		return
	}

	hc := &hostConn{
		hostID:           hostID,
		hostAuthToken:    reg.HostAuthToken,
		pairSlotHash:     reg.PairSlotHash,
		prevPairSlotHash: reg.PrevPairSlotHash,
		ipv6Candidates:   reg.IPv6Candidates,
		companionVersion: reg.CompanionVersion,
		conn:             sc,
	}

	var replaced *hostConn
	s.mu.Lock()
	if existing, ok := s.hosts[hc.hostID]; ok {
		s.unindexHostSlotsLocked(existing)
		replaced = existing
	} else if len(s.hosts) >= s.cfg.MaxRegisteredHosts {
		s.mu.Unlock()
		sc.CloseWithCode(CloseTooManyRequests, "host_limit")
		return
	}
	s.hosts[hc.hostID] = hc
	s.indexHostSlotsLocked(hc)
	s.mu.Unlock()

	if replaced != nil {
		replaced.conn.CloseWithCode(CloseReplaced, "replaced")
	}

	defer s.unregisterHost(hc)

	ttlSec := int(s.cfg.HostHeartbeatTimeout.Seconds())
	if ttlSec < 1 {
		ttlSec = 1
	}
	if err := sc.WriteJSON(HostRegisteredResponse{
		Type:   "host.registered",
		OK:     true,
		TTLSec: ttlSec,
	}, s.cfg.ControlWriteTimeout); err != nil {
		return
	}

	// Main control loop: host.update_code & ping/pong.
	for {
		_ = rawConn.SetReadDeadline(time.Now().Add(s.cfg.HostHeartbeatTimeout))
		msgType, data, err := rawConn.ReadMessage()
		if err != nil {
			return
		}
		if msgType != websocket.TextMessage {
			continue
		}
		var msg HostInboundMessage
		if err := json.Unmarshal(data, &msg); err != nil {
			continue
		}

		switch msg.Type {
		case "ping":
			if err := sc.WriteJSON(PongResponse{
				Type: "pong",
				TS:   msg.TS,
			}, s.cfg.ControlWriteTimeout); err != nil {
				return
			}
		case "host.update_code":
			s.mu.Lock()
			if s.hosts[hc.hostID] == hc {
				s.unindexHostSlotsLocked(hc)
				hc.pairSlotHash = msg.PairSlotHash
				hc.prevPairSlotHash = msg.PrevPairSlotHash
				s.indexHostSlotsLocked(hc)
			}
			s.mu.Unlock()
		}
	}
}

func (s *Server) indexHostSlotsLocked(hc *hostConn) {
	if hc.pairSlotHash != "" {
		set := s.currentSlots[hc.pairSlotHash]
		if set == nil {
			set = make(map[*hostConn]struct{})
			s.currentSlots[hc.pairSlotHash] = set
		}
		set[hc] = struct{}{}
	}
	if hc.prevPairSlotHash != "" {
		set := s.prevSlots[hc.prevPairSlotHash]
		if set == nil {
			set = make(map[*hostConn]struct{})
			s.prevSlots[hc.prevPairSlotHash] = set
		}
		set[hc] = struct{}{}
	}
}

func (s *Server) unindexHostSlotsLocked(hc *hostConn) {
	if hc.pairSlotHash != "" {
		if set, ok := s.currentSlots[hc.pairSlotHash]; ok {
			delete(set, hc)
			if len(set) == 0 {
				delete(s.currentSlots, hc.pairSlotHash)
			}
		}
	}
	if hc.prevPairSlotHash != "" {
		if set, ok := s.prevSlots[hc.prevPairSlotHash]; ok {
			delete(set, hc)
			if len(set) == 0 {
				delete(s.prevSlots, hc.prevPairSlotHash)
			}
		}
	}
}

func (s *Server) unregisterHost(hc *hostConn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hosts[hc.hostID] == hc {
		s.unindexHostSlotsLocked(hc)
		delete(s.hosts, hc.hostID)
	}
}

func (s *Server) findHostBySlotLocked(slot string) *hostConn {
	if slot == "" {
		return nil
	}
	if set, ok := s.currentSlots[slot]; ok {
		for hc := range set {
			return hc
		}
	}
	if set, ok := s.prevSlots[slot]; ok {
		for hc := range set {
			return hc
		}
	}
	return nil
}

func (s *Server) handleWSPairClient(w http.ResponseWriter, r *http.Request) {
	// Per-IP rolling-window anti-brute-force rate limit before WebSocket upgrade.
	if !s.pairRL.Allow(ClientIPWithPolicy(r, s.cfg.TrustProxyHeaders)) {
		writeRateLimited(w)
		return
	}

	rawConn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	clientConn := newSafeConn(rawConn)
	defer clientConn.Close()

	slot := r.URL.Query().Get("slot")
	if slot == "" {
		clientConn.CloseWithCode(CloseNotFound, "slot_not_found")
		return
	}

	sessionID, err := NewUUIDv4()
	if err != nil {
		clientConn.CloseWithCode(websocket.CloseInternalServerErr, "session_id_error")
		return
	}

	pp := &pendingPair{
		sessionID: sessionID,
		hostCh:    make(chan *safeConn, 1),
		done:      make(chan struct{}),
	}

	s.mu.Lock()
	hc := s.findHostBySlotLocked(slot)
	if hc == nil {
		s.mu.Unlock()
		clientConn.CloseWithCode(CloseNotFound, "slot_not_found")
		return
	}
	pp.hostID = hc.hostID
	s.pendingPairs[sessionID] = pp
	s.mu.Unlock()

	if err := hc.conn.WriteJSON(HostPairIncomingMessage{
		Type:      "host.pair_incoming",
		SessionID: sessionID,
	}, s.cfg.ControlWriteTimeout); err != nil {
		s.mu.Lock()
		delete(s.pendingPairs, sessionID)
		s.mu.Unlock()
		clientConn.CloseWithCode(CloseNotFound, "slot_not_found")
		return
	}

	timer := time.NewTimer(s.cfg.PairJoinTimeout)
	defer timer.Stop()

	var hostConn *safeConn
	select {
	case hostConn = <-pp.hostCh:
	case <-s.ctx.Done():
		if !s.removePendingPair(sessionID, pp) {
			hostConn = <-pp.hostCh
			hostConn.CloseWithCode(websocket.CloseGoingAway, "server_shutdown")
		}
		close(pp.done)
		clientConn.CloseWithCode(websocket.CloseGoingAway, "server_shutdown")
		return
	case <-timer.C:
		if popped := s.removePendingPair(sessionID, pp); !popped {
			hostConn = <-pp.hostCh
		} else {
			close(pp.done)
			clientConn.CloseWithCode(CloseJoinTimeout, "host_join_timeout")
			return
		}
	}

	defer func() {
		hostConn.Close()
		close(pp.done)
	}()

	ready := PairReadyMessage{
		Type:      "pair.ready",
		SessionID: sessionID,
	}
	if err := hostConn.WriteJSON(ready, s.cfg.ControlWriteTimeout); err != nil {
		clientConn.CloseWithCode(websocket.CloseGoingAway, "host_write_failed")
		return
	}
	if err := clientConn.WriteJSON(ready, s.cfg.ControlWriteTimeout); err != nil {
		hostConn.CloseWithCode(websocket.CloseGoingAway, "client_write_failed")
		return
	}

	bridgeBinary(
		s.ctx,
		clientConn,
		hostConn,
		s.cfg.MaxBinaryFrameBytes,
		s.cfg.MaxTunnelBytesPerSec,
		s.cfg.PairIdleTimeout,
		s.cfg.WriteTimeout,
	)
}

func (s *Server) removePendingPair(sessionID string, pp *pendingPair) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, ok := s.pendingPairs[sessionID]; ok && cur == pp {
		delete(s.pendingPairs, sessionID)
		return true
	}
	return false
}

func (s *Server) handleWSPairHost(w http.ResponseWriter, r *http.Request) {
	rawConn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	hostConn := newSafeConn(rawConn)

	sessionID := r.URL.Query().Get("session")
	if sessionID == "" {
		hostConn.CloseWithCode(CloseBadRequest, "invalid_params")
		return
	}

	s.mu.Lock()
	pp, ok := s.pendingPairs[sessionID]
	if ok {
		delete(s.pendingPairs, sessionID)
	}
	s.mu.Unlock()

	if !ok {
		hostConn.CloseWithCode(CloseNotFound, "session_not_found")
		return
	}

	pp.hostCh <- hostConn
	select {
	case <-pp.done:
	case <-s.ctx.Done():
		hostConn.Close()
	}
}

func (s *Server) handleWSTunnel(w http.ResponseWriter, r *http.Request) {
	if !s.tunnelRL.Allow(ClientIPWithPolicy(r, s.cfg.TrustProxyHeaders)) {
		writeRateLimited(w)
		return
	}
	rawConn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	sc := newSafeConn(rawConn)

	role := r.URL.Query().Get("role")
	switch role {
	case "client":
		s.handleWSTunnelClient(sc, r)
	case "host":
		s.handleWSTunnelHost(sc, r)
	default:
		sc.CloseWithCode(CloseBadRequest, "invalid_role")
	}
}

func (s *Server) handleWSTunnelClient(clientConn *safeConn, r *http.Request) {
	defer clientConn.Close()

	q := r.URL.Query()
	hostID := NormalizeHostID(q.Get("hostId"))
	auth := q.Get("auth")
	target := q.Get("target")
	if hostID == "" || auth == "" || (target != "rfb" && target != "companion") {
		clientConn.CloseWithCode(CloseBadRequest, "invalid_params")
		return
	}

	sessionID, err := NewUUIDv4()
	if err != nil {
		clientConn.CloseWithCode(websocket.CloseInternalServerErr, "session_id_error")
		return
	}

	pt := &pendingTunnel{
		sessionID: sessionID,
		hostID:    hostID,
		target:    target,
		hostCh:    make(chan *safeConn, 1),
		done:      make(chan struct{}),
	}

	s.mu.Lock()
	hc, ok := s.hosts[hostID]
	if !ok {
		s.mu.Unlock()
		clientConn.CloseWithCode(CloseNotFound, "host_offline")
		return
	}
	if !ConstantTimeTokenEqual(auth, hc.hostAuthToken) {
		s.mu.Unlock()
		clientConn.CloseWithCode(CloseUnauthorized, "unauthorized")
		return
	}
	if s.totalTunnels >= s.cfg.MaxActiveTunnels || s.hostTunnelCounts[hostID] >= s.cfg.MaxTunnelsPerHost {
		s.mu.Unlock()
		clientConn.CloseWithCode(CloseTooManyRequests, "tunnel_limit")
		return
	}
	s.totalTunnels++
	s.hostTunnelCounts[hostID]++
	pt.hostAuthToken = hc.hostAuthToken
	s.pendingTunnels[sessionID] = pt
	s.mu.Unlock()

	var releaseOnce sync.Once
	releaseSlot := func() {
		releaseOnce.Do(func() {
			s.mu.Lock()
			s.totalTunnels--
			s.hostTunnelCounts[hostID]--
			if s.hostTunnelCounts[hostID] <= 0 {
				delete(s.hostTunnelCounts, hostID)
			}
			s.mu.Unlock()
		})
	}
	defer releaseSlot()

	if err := hc.conn.WriteJSON(HostTunnelIncomingMessage{
		Type:      "host.tunnel_incoming",
		SessionID: sessionID,
		Target:    target,
	}, s.cfg.ControlWriteTimeout); err != nil {
		s.removePendingTunnel(sessionID, pt)
		clientConn.CloseWithCode(CloseNotFound, "host_offline")
		return
	}

	timer := time.NewTimer(s.cfg.TunnelJoinTimeout)
	defer timer.Stop()

	var hostConn *safeConn
	select {
	case hostConn = <-pt.hostCh:
	case <-s.ctx.Done():
		if !s.removePendingTunnel(sessionID, pt) {
			hostConn = <-pt.hostCh
			hostConn.CloseWithCode(websocket.CloseGoingAway, "server_shutdown")
		}
		close(pt.done)
		clientConn.CloseWithCode(websocket.CloseGoingAway, "server_shutdown")
		return
	case <-timer.C:
		if popped := s.removePendingTunnel(sessionID, pt); !popped {
			hostConn = <-pt.hostCh
		} else {
			close(pt.done)
			clientConn.CloseWithCode(CloseJoinTimeout, "host_join_timeout")
			return
		}
	}

	s.activeTunnels.Add(1)
	defer func() {
		s.activeTunnels.Add(-1)
		hostConn.Close()
		close(pt.done)
	}()

	ready := TunnelReadyMessage{
		Type:      "tunnel.ready",
		SessionID: sessionID,
		Target:    target,
	}
	if err := hostConn.WriteJSON(ready, s.cfg.ControlWriteTimeout); err != nil {
		clientConn.CloseWithCode(websocket.CloseGoingAway, "host_write_failed")
		return
	}
	if err := clientConn.WriteJSON(ready, s.cfg.ControlWriteTimeout); err != nil {
		hostConn.CloseWithCode(websocket.CloseGoingAway, "client_write_failed")
		return
	}

	bridgeBinary(
		s.ctx,
		clientConn,
		hostConn,
		s.cfg.MaxBinaryFrameBytes,
		s.cfg.MaxTunnelBytesPerSec,
		s.cfg.TunnelIdleTimeout,
		s.cfg.WriteTimeout,
	)
}

func (s *Server) removePendingTunnel(sessionID string, pt *pendingTunnel) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, ok := s.pendingTunnels[sessionID]; ok && cur == pt {
		delete(s.pendingTunnels, sessionID)
		return true
	}
	return false
}

func (s *Server) handleWSTunnelHost(hostConn *safeConn, r *http.Request) {
	q := r.URL.Query()
	sessionID := q.Get("session")
	auth := q.Get("auth")
	if sessionID == "" || auth == "" {
		hostConn.CloseWithCode(CloseBadRequest, "invalid_params")
		return
	}

	s.mu.Lock()
	pt, ok := s.pendingTunnels[sessionID]
	if !ok {
		s.mu.Unlock()
		hostConn.CloseWithCode(CloseNotFound, "session_not_found")
		return
	}
	if !ConstantTimeTokenEqual(auth, pt.hostAuthToken) {
		s.mu.Unlock()
		hostConn.CloseWithCode(CloseUnauthorized, "unauthorized")
		return
	}
	delete(s.pendingTunnels, sessionID)
	s.mu.Unlock()

	pt.hostCh <- hostConn
	select {
	case <-pt.done:
	case <-s.ctx.Done():
		hostConn.Close()
	}
}
