package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ebpf-inference-guard/gateway-go/internal/api"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func run() error {
	addr := env("API_ADDR", "127.0.0.1:8080")
	host, port, err := net.SplitHostPort(addr)
	if host == "localhost" {
		host = "127.0.0.1"
	}
	ip, _ := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() {
		return errors.New("API_ADDR must use a loopback host and port")
	}
	addr = net.JoinHostPort(host, port)
	signals, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	db, err := pgxpool.New(signals, env("DATABASE_URL", "postgres://shield:shield@127.0.0.1:55432/shield?sslmode=disable"))
	if err != nil {
		return err
	}
	defer db.Close()
	redisConfig, err := redis.ParseURL(env("REDIS_URL", "redis://127.0.0.1:6379/0"))
	if err != nil {
		return err
	}
	redisConfig.DialTimeout, redisConfig.ReadTimeout, redisConfig.WriteTimeout = 200*time.Millisecond, 200*time.Millisecond, 200*time.Millisecond
	redisConfig.PoolTimeout, redisConfig.MaxRetries, redisConfig.ContextTimeoutEnabled = 200*time.Millisecond, -1, true
	rdb := redis.NewClient(redisConfig)
	defer rdb.Close()

	server := &http.Server{Addr: addr, Handler: api.Handler(db, rdb), ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout: 5 * time.Second, WriteTimeout: 6 * time.Second, IdleTimeout: 30 * time.Second}
	failed := make(chan error, 1)
	go func() { failed <- server.ListenAndServe() }()
	slog.Info("API starting", "addr", addr)
	select {
	case err = <-failed:
	case <-signals.Done():
	}
	deadline, stopDeadline := context.WithTimeout(context.Background(), 12*time.Second)
	defer stopDeadline()
	if shutdownErr := server.Shutdown(deadline); shutdownErr != nil {
		_ = server.Close()
	}
	return err
}

func main() {
	if err := run(); err != nil {
		slog.Error("API stopped", "error", err)
		os.Exit(1)
	}
}
