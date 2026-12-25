package relay

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	ServiceName = "tapdesk-relay"
	Version     = "3.1.0"

	DefaultListenAddr            = "127.0.0.1:18910"
	DefaultMaxRegisteredHosts    = 10000
	DefaultMaxActiveTunnels      = 500
	DefaultMaxTunnelsPerHost     = 4
	DefaultMaxTunnelBytesPerSec  = 2_621_440 // 2.5 MiB/s per direction
	DefaultMaxControlTextBytes   = 64 * 1024
	DefaultMaxBinaryFrameBytes   = 4 * 1024 * 1024
	DefaultTunnelIdleTimeout     = 10 * time.Minute
	DefaultHostHeartbeatTimeout  = 75 * time.Second
	DefaultHostRegisterTimeout   = 15 * time.Second
	DefaultPairJoinTimeout       = 8 * time.Second
	DefaultPairIdleTimeout       = 2 * time.Minute
	DefaultTunnelJoinTimeout     = 10 * time.Second
	DefaultPairRateLimitPerMin   = 10
	DefaultHostRateLimitPerMin   = 30
	DefaultTunnelRateLimitPerMin = 60
	DefaultWriteTimeout          = 30 * time.Second
	DefaultControlWriteTimeout   = 10 * time.Second
	DefaultReadHeaderTimeout     = 10 * time.Second
	DefaultHTTPIdleTimeout       = 120 * time.Second
	DefaultMemoryLimitBytes      = 256 * 1024 * 1024 // 256 MiB soft heap guardrail
	DefaultTrustProxyHeaders     = "loopback"
)

// Config holds all operational limits, timeouts, and proxy settings for the relay server.
type Config struct {
	MaxRegisteredHosts   int
	MaxActiveTunnels     int
	MaxTunnelsPerHost    int
	MaxTunnelBytesPerSec int64
	MaxControlTextBytes  int64
	MaxBinaryFrameBytes  int64
	TunnelIdleTimeout    time.Duration
	HostHeartbeatTimeout time.Duration
	HostRegisterTimeout  time.Duration
	PairJoinTimeout      time.Duration
	PairIdleTimeout      time.Duration
	TunnelJoinTimeout    time.Duration
	PairRateLimitPerMin   int
	HostRateLimitPerMin   int
	TunnelRateLimitPerMin int
	WriteTimeout          time.Duration
	ControlWriteTimeout   time.Duration
	ReadHeaderTimeout     time.Duration
	HTTPIdleTimeout       time.Duration
	MemoryLimitBytes      int64
	// HealthAdminToken optionally gates detailed /health metrics behind
	// `Authorization: Bearer <HEALTH_ADMIN_TOKEN>`. When empty, /health returns
	// only minimal `{ok, service, version}`.
	HealthAdminToken string
	// TrustProxyHeaders controls when X-Real-IP / X-Forwarded-For are honored:
	// "loopback" (default), "private" (loopback + RFC1918/ULA, ideal behind Docker Caddy/Nginx),
	// "all" (always trust), or "none" (never trust).
	TrustProxyHeaders string
}

// DefaultConfig returns the production defaults required by TapDesk Relay Protocol v3.
func DefaultConfig() Config {
	return Config{
		MaxRegisteredHosts:   DefaultMaxRegisteredHosts,
		MaxActiveTunnels:     DefaultMaxActiveTunnels,
		MaxTunnelsPerHost:    DefaultMaxTunnelsPerHost,
		MaxTunnelBytesPerSec: DefaultMaxTunnelBytesPerSec,
		MaxControlTextBytes:  DefaultMaxControlTextBytes,
		MaxBinaryFrameBytes:  DefaultMaxBinaryFrameBytes,
		TunnelIdleTimeout:    DefaultTunnelIdleTimeout,
		HostHeartbeatTimeout: DefaultHostHeartbeatTimeout,
		HostRegisterTimeout:  DefaultHostRegisterTimeout,
		PairJoinTimeout:      DefaultPairJoinTimeout,
		PairIdleTimeout:      DefaultPairIdleTimeout,
		TunnelJoinTimeout:    DefaultTunnelJoinTimeout,
		PairRateLimitPerMin:   DefaultPairRateLimitPerMin,
		HostRateLimitPerMin:   DefaultHostRateLimitPerMin,
		TunnelRateLimitPerMin: DefaultTunnelRateLimitPerMin,
		WriteTimeout:          DefaultWriteTimeout,
		ControlWriteTimeout:  DefaultControlWriteTimeout,
		ReadHeaderTimeout:    DefaultReadHeaderTimeout,
		HTTPIdleTimeout:      DefaultHTTPIdleTimeout,
		MemoryLimitBytes:     DefaultMemoryLimitBytes,
		TrustProxyHeaders:    DefaultTrustProxyHeaders,
	}
}

// ListenAddrFromEnv resolves the HTTP bind address from LISTEN_ADDR or PORT.
// If LISTEN_ADDR is set, it takes precedence. Otherwise if PORT is set, binds ":<PORT>".
// Otherwise returns DefaultListenAddr ("127.0.0.1:18910").
func ListenAddrFromEnv() string {
	if addr := strings.TrimSpace(os.Getenv("LISTEN_ADDR")); addr != "" {
		return addr
	}
	if port := strings.TrimSpace(os.Getenv("PORT")); port != "" {
		if strings.HasPrefix(port, ":") {
			return port
		}
		return ":" + port
	}
	return DefaultListenAddr
}

// ConfigFromEnv builds a Config starting from DefaultConfig and applying environment variable overrides.
func ConfigFromEnv() (Config, error) {
	cfg := DefaultConfig()

	var err error
	if cfg.MaxRegisteredHosts, err = envInt("MAX_REGISTERED_HOSTS", cfg.MaxRegisteredHosts); err != nil {
		return cfg, err
	}
	if cfg.MaxActiveTunnels, err = envInt("MAX_ACTIVE_TUNNELS", cfg.MaxActiveTunnels); err != nil {
		return cfg, err
	}
	if cfg.MaxTunnelsPerHost, err = envInt("MAX_TUNNELS_PER_HOST", cfg.MaxTunnelsPerHost); err != nil {
		return cfg, err
	}
	if cfg.MaxTunnelBytesPerSec, err = envInt64("MAX_TUNNEL_BYTES_PER_SEC", cfg.MaxTunnelBytesPerSec); err != nil {
		return cfg, err
	}
	if cfg.MaxControlTextBytes, err = envInt64("MAX_CONTROL_TEXT_BYTES", cfg.MaxControlTextBytes); err != nil {
		return cfg, err
	}
	if cfg.MaxBinaryFrameBytes, err = envInt64("MAX_BINARY_FRAME_BYTES", cfg.MaxBinaryFrameBytes); err != nil {
		return cfg, err
	}
	if cfg.PairRateLimitPerMin, err = envInt("PAIR_RATE_LIMIT_PER_MIN", cfg.PairRateLimitPerMin); err != nil {
		return cfg, err
	}
	if cfg.HostRateLimitPerMin, err = envInt("HOST_RATE_LIMIT_PER_MIN", cfg.HostRateLimitPerMin); err != nil {
		return cfg, err
	}
	if cfg.TunnelRateLimitPerMin, err = envInt("TUNNEL_RATE_LIMIT_PER_MIN", cfg.TunnelRateLimitPerMin); err != nil {
		return cfg, err
	}
	if cfg.TunnelIdleTimeout, err = envDuration("TUNNEL_IDLE_TIMEOUT", cfg.TunnelIdleTimeout); err != nil {
		return cfg, err
	}
	if cfg.HostHeartbeatTimeout, err = envDuration("HOST_HEARTBEAT_TIMEOUT", cfg.HostHeartbeatTimeout); err != nil {
		return cfg, err
	}
	if cfg.HostRegisterTimeout, err = envDuration("HOST_REGISTER_TIMEOUT", cfg.HostRegisterTimeout); err != nil {
		return cfg, err
	}
	if cfg.PairJoinTimeout, err = envDuration("PAIR_JOIN_TIMEOUT", cfg.PairJoinTimeout); err != nil {
		return cfg, err
	}
	if cfg.PairIdleTimeout, err = envDuration("PAIR_IDLE_TIMEOUT", cfg.PairIdleTimeout); err != nil {
		return cfg, err
	}
	if cfg.TunnelJoinTimeout, err = envDuration("TUNNEL_JOIN_TIMEOUT", cfg.TunnelJoinTimeout); err != nil {
		return cfg, err
	}
	if cfg.WriteTimeout, err = envDuration("WRITE_TIMEOUT", cfg.WriteTimeout); err != nil {
		return cfg, err
	}
	if cfg.ControlWriteTimeout, err = envDuration("CONTROL_WRITE_TIMEOUT", cfg.ControlWriteTimeout); err != nil {
		return cfg, err
	}
	if cfg.ReadHeaderTimeout, err = envDuration("READ_HEADER_TIMEOUT", cfg.ReadHeaderTimeout); err != nil {
		return cfg, err
	}
	if cfg.HTTPIdleTimeout, err = envDuration("HTTP_IDLE_TIMEOUT", cfg.HTTPIdleTimeout); err != nil {
		return cfg, err
	}
	if memMiB, err := envInt64("MEMORY_LIMIT_MIB", cfg.MemoryLimitBytes/(1024*1024)); err != nil {
		return cfg, err
	} else {
		cfg.MemoryLimitBytes = memMiB * 1024 * 1024
	}
	if tp := strings.ToLower(strings.TrimSpace(os.Getenv("TRUST_PROXY_HEADERS"))); tp != "" {
		switch tp {
		case "loopback", "private", "all", "none":
			cfg.TrustProxyHeaders = tp
		default:
			return cfg, fmt.Errorf("TRUST_PROXY_HEADERS must be one of loopback, private, all, none (got %q)", tp)
		}
	}
	cfg.HealthAdminToken = strings.TrimSpace(os.Getenv("HEALTH_ADMIN_TOKEN"))

	return cfg.withDefaults(), nil
}

func envInt(key string, fallback int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v <= 0 {
		return fallback, fmt.Errorf("%s must be a positive integer (got %q)", key, raw)
	}
	return v, nil
}

func envInt64(key string, fallback int64) (int64, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v <= 0 {
		return fallback, fmt.Errorf("%s must be a positive integer (got %q)", key, raw)
	}
	return v, nil
}

func envDuration(key string, fallback time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return fallback, fmt.Errorf("%s must be a positive Go duration such as 30s or 10m (got %q)", key, raw)
	}
	return d, nil
}

func (c Config) withDefaults() Config {
	def := DefaultConfig()
	if c.MaxRegisteredHosts <= 0 {
		c.MaxRegisteredHosts = def.MaxRegisteredHosts
	}
	if c.MaxActiveTunnels <= 0 {
		c.MaxActiveTunnels = def.MaxActiveTunnels
	}
	if c.MaxTunnelsPerHost <= 0 {
		c.MaxTunnelsPerHost = def.MaxTunnelsPerHost
	}
	if c.MaxTunnelBytesPerSec <= 0 {
		c.MaxTunnelBytesPerSec = def.MaxTunnelBytesPerSec
	}
	if c.MaxControlTextBytes <= 0 {
		c.MaxControlTextBytes = def.MaxControlTextBytes
	}
	if c.MaxBinaryFrameBytes <= 0 {
		c.MaxBinaryFrameBytes = def.MaxBinaryFrameBytes
	}
	if c.TunnelIdleTimeout <= 0 {
		c.TunnelIdleTimeout = def.TunnelIdleTimeout
	}
	if c.HostHeartbeatTimeout <= 0 {
		c.HostHeartbeatTimeout = def.HostHeartbeatTimeout
	}
	if c.HostRegisterTimeout <= 0 {
		c.HostRegisterTimeout = def.HostRegisterTimeout
	}
	if c.HostRegisterTimeout > c.HostHeartbeatTimeout {
		c.HostRegisterTimeout = c.HostHeartbeatTimeout
	}
	if c.PairJoinTimeout <= 0 {
		c.PairJoinTimeout = def.PairJoinTimeout
	}
	if c.PairIdleTimeout <= 0 {
		c.PairIdleTimeout = def.PairIdleTimeout
	}
	if c.TunnelJoinTimeout <= 0 {
		c.TunnelJoinTimeout = def.TunnelJoinTimeout
	}
	if c.PairRateLimitPerMin <= 0 {
		c.PairRateLimitPerMin = def.PairRateLimitPerMin
	}
	if c.HostRateLimitPerMin <= 0 {
		c.HostRateLimitPerMin = def.HostRateLimitPerMin
	}
	if c.TunnelRateLimitPerMin <= 0 {
		c.TunnelRateLimitPerMin = def.TunnelRateLimitPerMin
	}
	if c.WriteTimeout <= 0 {
		c.WriteTimeout = def.WriteTimeout
	}
	if c.ControlWriteTimeout <= 0 {
		c.ControlWriteTimeout = def.ControlWriteTimeout
	}
	if c.ReadHeaderTimeout <= 0 {
		c.ReadHeaderTimeout = def.ReadHeaderTimeout
	}
	if c.HTTPIdleTimeout <= 0 {
		c.HTTPIdleTimeout = def.HTTPIdleTimeout
	}
	if c.MemoryLimitBytes <= 0 {
		c.MemoryLimitBytes = def.MemoryLimitBytes
	}
	if c.TrustProxyHeaders == "" {
		c.TrustProxyHeaders = def.TrustProxyHeaders
	}
	return c
}
