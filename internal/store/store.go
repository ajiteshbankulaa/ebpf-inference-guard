package store

import (
	"context"
	"net/netip"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Block struct {
	IP      netip.Addr `json:"ip_address"`
	Reason  string     `json:"reason"`
	Created time.Time  `json:"created_at"`
	Expires *time.Time `json:"expires_at"`
}

type Window struct {
	Agent    string     `json:"agent_id"`
	IP       netip.Addr `json:"source_ip"`
	PPS      float64    `json:"pps"`
	SYN      float64    `json:"syn_ratio"`
	Bytes    float64    `json:"mean_packet_bytes"`
	CV       float64    `json:"iat_cv"`
	Samples  int32      `json:"sample_count"`
	Recorded time.Time  `json:"recorded_at"`
}

const active = "(expires_at IS NULL OR expires_at > now())"

func Blocks(ctx context.Context, db *pgxpool.Pool) ([]Block, error) {
	rows, err := db.Query(ctx, "SELECT ip_address AS ip,reason,created_at AS created,expires_at AS expires FROM blocklist WHERE "+active+" ORDER BY ip_address")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Block])
}

func Insert(ctx context.Context, db *pgxpool.Pool, id uuid.UUID, windows []Window) error {
	return pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "INSERT INTO telemetry_batches VALUES ($1) ON CONFLICT DO NOTHING", id.String())
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		_, err = tx.CopyFrom(ctx, pgx.Identifier{"traffic_windows"},
			[]string{"agent_id", "source_ip", "pps", "syn_ratio", "mean_packet_bytes", "iat_cv", "sample_count", "recorded_at"},
			pgx.CopyFromSlice(len(windows), func(i int) ([]any, error) {
				w := windows[i]
				return []any{w.Agent, w.IP, w.PPS, w.SYN, w.Bytes, w.CV, w.Samples, w.Recorded}, nil
			}))
		return err
	})
}

func Traffic(ctx context.Context, db *pgxpool.Pool, ip netip.Addr, from, to time.Time, limit, offset int) ([]Window, error) {
	args := []any{from, to, limit, offset}
	filter := ""
	if ip.IsValid() {
		filter = " AND source_ip = $5"
		args = append(args, ip)
	}
	rows, err := db.Query(ctx, "SELECT agent_id,source_ip,pps,syn_ratio,mean_packet_bytes,iat_cv,sample_count,recorded_at FROM traffic_windows WHERE recorded_at >= $1 AND recorded_at < $2"+filter+" ORDER BY recorded_at DESC,id DESC LIMIT $3 OFFSET $4", args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Window])
}
