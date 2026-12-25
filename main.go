package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/wangyanshang/tapdesk-relay/relay"
)

func main() {
	cfg, err := relay.ConfigFromEnv()
	if err != nil {
		log.Fatalf("invalid configuration: %v", err)
	}

	if cfg.MemoryLimitBytes > 0 {
		debug.SetMemoryLimit(cfg.MemoryLimitBytes)
	}

	defaultListen := relay.ListenAddrFromEnv()
	listenAddr := flag.String("listen", defaultListen, "HTTP listen address (overrides LISTEN_ADDR / PORT)")
	flag.Parse()

	srv := relay.NewServer(cfg)
	httpServer := &http.Server{
		Addr:              *listenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		IdleTimeout:       cfg.HTTPIdleTimeout,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf(
			"%s v%s listening on %s (maxHosts=%d maxTunnels=%d perHost=%d rate=%dB/s memLimit=%dMiB)",
			relay.ServiceName,
			relay.Version,
			*listenAddr,
			cfg.MaxRegisteredHosts,
			cfg.MaxActiveTunnels,
			cfg.MaxTunnelsPerHost,
			cfg.MaxTunnelBytesPerSec,
			cfg.MemoryLimitBytes/(1024*1024),
		)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
		close(errCh)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		if err != nil {
			log.Fatalf("server error: %v", err)
		}
	case sig := <-sigCh:
		log.Printf("received signal %s, shutting down...", sig)
		srv.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(ctx); err != nil {
			log.Printf("shutdown error: %v", err)
		}
	}
}
