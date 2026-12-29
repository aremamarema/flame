// Command flame runs the Flame VPN panel: web UI + API, subscription server,
// node agent API and (optionally) built-in ACME HTTPS.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"flame/internal/api"
	"flame/internal/config"
	"flame/internal/store"
	"flame/internal/version"
)

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Printf("flame %s (%s)\n", version.Version, version.Commit)
		return
	}
	log.SetFlags(log.LstdFlags)
	log.Printf("Flame panel %s starting", version.Version)

	cfg := config.PanelFromEnv()
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		log.Fatalf("create data dir: %v", err)
	}
	st, err := store.Open(filepath.Join(cfg.DataDir, "flame.db"))
	if err != nil {
		log.Fatalf("open database: %v", err)
	}
	defer st.Close()

	if err := api.Bootstrap(st, cfg); err != nil {
		log.Fatalf("bootstrap: %v", err)
	}
	tlsMgr, err := api.NewTLSManager(cfg, st)
	if err != nil {
		log.Fatalf("tls: %v", err)
	}
	srv := api.New(st, cfg, version.Version, tlsMgr)

	// Periodic session cleanup.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		t := time.NewTicker(10 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				_ = st.CleanupSessions()
			}
		}
	}()

	errCh := make(chan error, 3)
	servers := []*http.Server{}

	if tlsMgr.Enabled() {
		httpsSrv := &http.Server{
			Addr:              cfg.HTTPSAddr,
			Handler:           srv.Handler(),
			TLSConfig:         tlsMgr.TLSConfig(),
			ReadHeaderTimeout: 15 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
		servers = append(servers, httpsSrv)
		go func() {
			log.Printf("HTTPS panel listening on %s", cfg.HTTPSAddr)
			errCh <- httpsSrv.ListenAndServeTLS("", "")
		}()
		if cfg.HTTPAddr != "" {
			httpSrv := &http.Server{
				Addr:              cfg.HTTPAddr,
				Handler:           tlsMgr.HTTPHandler(portOnly(cfg.HTTPSAddr)),
				ReadHeaderTimeout: 15 * time.Second,
			}
			servers = append(servers, httpSrv)
			go func() {
				log.Printf("HTTP (ACME + redirects) listening on %s", cfg.HTTPAddr)
				if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
					log.Printf("WARNING: HTTP listener on %s failed: %v (ACME HTTP-01 will not work)", cfg.HTTPAddr, err)
				}
			}()
		}
	} else {
		httpSrv := &http.Server{
			Addr:              cfg.Listen,
			Handler:           srv.Handler(),
			ReadHeaderTimeout: 15 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
		servers = append(servers, httpSrv)
		go func() {
			log.Printf("HTTP panel listening on %s (TLS disabled)", cfg.Listen)
			errCh <- httpSrv.ListenAndServe()
		}()
	}

	select {
	case <-ctx.Done():
		log.Printf("shutting down")
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server error: %v", err)
		}
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(shutdownCtx)
	}
}

func portOnly(addr string) string {
	i := 0
	for i < len(addr) && addr[i] != ':' {
		i++
	}
	if i >= len(addr) {
		return ""
	}
	return addr[i+1:]
}
