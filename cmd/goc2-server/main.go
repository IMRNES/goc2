// goc2-server is a self-hosted C2 teamserver implementing the /api/v1/c2/*
// contract consumed by ARTEX and FORANG's c2client.
package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/IMRNES/goc2/internal/api"
	"github.com/IMRNES/goc2/internal/store"
)

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	addr := flag.String("addr", env("GOC2_LISTEN", "127.0.0.1:18400"), "operator API listen address")
	beaconDir := flag.String("beacon-dir", env("GOC2_BEACON_DIR", "/opt/goc2/beacon"), "directory holding prebuilt beacon binaries")
	flag.Parse()

	dsn := env("GOC2_DSN", "")
	if dsn == "" {
		log.Fatal("GOC2_DSN is required (postgres://user:pass@host:5432/goc2?sslmode=disable)")
	}
	token := env("GOC2_TOKEN", "")
	if token == "" {
		log.Fatal("GOC2_TOKEN is required")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := store.Open(ctx, dsn)
	if err != nil {
		log.Fatalf("database: %v", err)
	}
	defer st.DB.Close()

	srv := api.New(st, token, *beaconDir)
	srv.ResumeListeners(ctx)

	httpSrv := &http.Server{Addr: *addr, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		log.Printf("goc2-server listening on %s", *addr)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("listen: %v", err)
		}
	}()
	<-ctx.Done()
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutCtx)
}
