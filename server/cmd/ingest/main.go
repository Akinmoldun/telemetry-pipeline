package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"telemetry-pipeline/server/internal/anchor"
	"telemetry-pipeline/server/internal/auth"
	"telemetry-pipeline/server/internal/config"
	"telemetry-pipeline/server/internal/db"
	"telemetry-pipeline/server/internal/ingest"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pool, err := db.NewPool(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Fatal(err)
	}
	defer pool.Close()
	if err := pool.Migrate(ctx); err != nil {
		log.Fatalf("migration failed: %v", err)
	}

	anchors, err := anchor.Open(cfg.AnchorKeyFile, cfg.AnchorLogFile)
	if err != nil {
		log.Fatalf("anchor init failed: %v", err)
	}
	if err := pool.AnchorLatest(ctx, anchors); err != nil {
		log.Fatalf("initial anchor failed: %v", err)
	}
	go func() {
		ticker := time.NewTicker(cfg.AnchorInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if err := pool.AnchorLatest(ctx, anchors); err != nil {
					log.Printf("anchor error: %v", err)
				}
			case <-ctx.Done():
				return
			}
		}
	}()

	ingH := &ingest.Handler{Pool: pool, Anchors: anchors, MaxBatch: cfg.MaxBatch, MaxBodyBytes: cfg.MaxBodyBytes, OperatorToken: cfg.OperatorToken}
	readH := &ingest.ReadHandler{Pool: pool, OperatorToken: cfg.OperatorToken}
	adminH := &ingest.AdminHandler{Pool: pool, Anchors: anchors, OperatorToken: cfg.OperatorToken}

	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.Recoverer)
	r.Use(middleware.Timeout(30 * time.Second))

	r.Get("/healthz", func(w http.ResponseWriter, r *http.Request) {
		c, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := pool.Ping(c); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			w.Write([]byte(`{"status":"down"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status":"ok"}`))
	})

	rl := ingest.NewRateLimiter(10, 20)
	r.With(rl.Middleware).Post("/v1/ingest", ingH.ServeHTTP)
	r.Get("/v1/events", readH.ServeHTTP)
	r.Handle("/v1/admin", adminH)
	r.Handle("/v1/admin/*", adminH)

	// metrics endpoint (operator auth required)
	r.Get("/metrics", func(w http.ResponseWriter, r *http.Request) {
		if !auth.OperatorOK(r, cfg.OperatorToken) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		metricsHandler(pool)(w, r)
	})

	srv := &http.Server{
		Addr:         cfg.ListenAddr,
		Handler:      r,
		ReadTimeout:  cfg.ReadTimeout,
		WriteTimeout: cfg.WriteTimeout,
		IdleTimeout:  cfg.IdleTimeout,
	}

	// TLS
	go func() {
		if cfg.DevInsecure {
			log.Printf("DEV_INSECURE: serving plain HTTP on %s", cfg.ListenAddr)
			if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatal(err)
			}
		} else {
			if err := srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey); err != nil && err != http.ErrServerClosed {
				log.Fatal(err)
			}
		}
	}()

	<-ctx.Done()
	log.Println("shutting down")
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	srv.Shutdown(shutCtx)
}

func metricsHandler(pool *db.Pool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		var n int64
		pool.QueryRow(r.Context(), `SELECT count(*) FROM events`).Scan(&n)
		fmt.Fprintf(w, "telemetry_events_total %d\n", n)
	}
}
