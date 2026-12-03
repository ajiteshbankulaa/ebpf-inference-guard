package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/ebpf-inference-guard/gateway-go/internal/cache"
	"github.com/ebpf-inference-guard/gateway-go/internal/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

func reply(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func problem(w http.ResponseWriter, status int, msg string) {
	reply(w, status, map[string]string{"error": msg})
}

func decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mediaType != "application/json" {
		problem(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return false
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	d.DisallowUnknownFields()
	err := d.Decode(dst)
	if err == nil {
		if err = d.Decode(new(any)); err == io.EOF {
			return true
		}
	}
	var size *http.MaxBytesError
	if errors.As(err, &size) {
		problem(w, 413, "request body exceeds 1 MiB")
	} else {
		problem(w, 400, "invalid JSON body")
	}
	return false
}

func list[T any](rows []T) []T {
	if rows == nil {
		return []T{}
	}
	return rows
}

func Handler(db *pgxpool.Pool, redis *redis.Client) http.Handler {
	mux := http.NewServeMux()
	handle := func(pattern string, fn func(http.ResponseWriter, *http.Request) error) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			id := uuid.NewString()
			w.Header().Set("X-Request-ID", id)
			ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
			defer cancel()
			slog.Info("request", "request_id", id, "route", pattern)
			if err := fn(w, r.WithContext(ctx)); err != nil {
				slog.Error("request failed", "request_id", id, "error", err)
				problem(w, 503, "service temporarily unavailable")
			}
		})
	}
	handle("GET /healthz", func(w http.ResponseWriter, r *http.Request) error {
		reply(w, 200, map[string]string{"status": "ok"})
		return nil
	})
	handle("GET /readyz", func(w http.ResponseWriter, r *http.Request) error {
		var ready bool
		if err := db.QueryRow(r.Context(), "SELECT to_regclass('traffic_windows') IS NOT NULL AND to_regclass('blocklist') IS NOT NULL AND to_regclass('telemetry_batches') IS NOT NULL").Scan(&ready); err != nil {
			return err
		}
		if !ready {
			return errors.New("database schema missing")
		}
		reply(w, 200, map[string]string{"status": "ready"})
		return nil
	})
	handle("GET /v1/blocklist", func(w http.ResponseWriter, r *http.Request) error {
		rows, err := cache.Blocks(r.Context(), db, redis)
		if err == nil {
			reply(w, 200, list(rows))
		}
		return err
	})
	handle("POST /v1/blocklist", func(w http.ResponseWriter, r *http.Request) error {
		var b struct {
			IP     netip.Addr `json:"ip_address"`
			Reason string     `json:"reason"`
			TTL    int64      `json:"ttl_seconds"`
		}
		if !decode(w, r, &b) {
			return nil
		}
		b.Reason = strings.TrimSpace(b.Reason)
		if !b.IP.Is4() || b.Reason == "" || len(b.Reason) > 512 || strings.ContainsRune(b.Reason, 0) || b.TTL < 0 || b.TTL > 31536000 {
			problem(w, 400, "provide an IPv4 address, a reason up to 512 bytes and TTL from 0 to 31536000 seconds")
			return nil
		}
		var expires *time.Time
		if b.TTL > 0 {
			t := time.Now().Add(time.Duration(b.TTL) * time.Second)
			expires = &t
		}
		var saved store.Block
		saved.IP, saved.Reason = b.IP, b.Reason
		err := db.QueryRow(r.Context(), `INSERT INTO blocklist(ip_address,reason,expires_at) VALUES ($1,$2,$3)
            ON CONFLICT (ip_address) DO UPDATE SET reason=excluded.reason,expires_at=excluded.expires_at
            RETURNING created_at,expires_at`, b.IP, b.Reason, expires).Scan(&saved.Created, &saved.Expires)
		if err != nil {
			return err
		}
		cache.Invalidate(redis)
		reply(w, 200, saved)
		return nil
	})
	handle("DELETE /v1/blocklist/{ip}", func(w http.ResponseWriter, r *http.Request) error {
		ip, err := netip.ParseAddr(r.PathValue("ip"))
		if err != nil || !ip.Is4() {
			problem(w, 400, "invalid IPv4 address")
			return nil
		}
		if _, err := db.Exec(r.Context(), "DELETE FROM blocklist WHERE ip_address=$1", ip); err != nil {
			return err
		}
		cache.Invalidate(redis)
		w.WriteHeader(204)
		return nil
	})
	handle("POST /v1/telemetry", func(w http.ResponseWriter, r *http.Request) error {
		id, err := uuid.Parse(r.Header.Get("Idempotency-Key"))
		if err != nil || id == uuid.Nil {
			problem(w, 400, "Idempotency-Key must be a UUID")
			return nil
		}
		var windows []store.Window
		if !decode(w, r, &windows) {
			return nil
		}
		if len(windows) == 0 || len(windows) > 1000 {
			problem(w, 400, "provide 1 to 1000 traffic windows")
			return nil
		}
		for _, v := range windows {
			if !v.IP.Is4() || strings.TrimSpace(v.Agent) == "" || len(v.Agent) > 128 || strings.ContainsRune(v.Agent, 0) || v.Recorded.IsZero() ||
				v.Samples <= 0 || v.PPS < 0 || v.SYN < 0 || v.SYN > 1 || v.Bytes < 0 || v.CV < 0 {
				problem(w, 400, "invalid traffic window")
				return nil
			}
		}
		if err := store.Insert(r.Context(), db, id, windows); err != nil {
			return err
		}
		w.WriteHeader(204)
		return nil
	})
	handle("GET /v1/telemetry", func(w http.ResponseWriter, r *http.Request) error {
		q := r.URL.Query()
		var ip netip.Addr
		now := time.Now()
		from, to, limit, offset := now.Add(-time.Hour), now, 100, 0
		parse := func(key string, dst any) error {
			s := q.Get(key)
			if s == "" {
				return nil
			}
			switch v := dst.(type) {
			case *netip.Addr:
				return v.UnmarshalText([]byte(s))
			case *time.Time:
				return v.UnmarshalText([]byte(s))
			case *int:
				n, err := strconv.Atoi(s)
				*v = n
				return err
			}
			return nil
		}
		if parse("ip", &ip) != nil || (ip.IsValid() && !ip.Is4()) || parse("from", &from) != nil ||
			parse("to", &to) != nil || !from.Before(to) || parse("limit", &limit) != nil ||
			limit < 1 || limit > 1000 || parse("offset", &offset) != nil || offset < 0 || offset > 100000 {
			problem(w, 400, "invalid IP, time range, limit or offset")
			return nil
		}
		rows, err := store.Traffic(r.Context(), db, ip, from, to, limit, offset)
		if err == nil {
			reply(w, 200, list(rows))
		}
		return err
	})
	return mux
}
