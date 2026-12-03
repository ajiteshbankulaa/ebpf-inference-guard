package cache

import (
	"context"
	"encoding/json"
	"log/slog"
	"slices"
	"time"

	"github.com/ebpf-inference-guard/gateway-go/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

const key = "shield:active-blocklist"

func Blocks(ctx context.Context, db *pgxpool.Pool, redis *redis.Client) ([]store.Block, error) {
	var blocks []store.Block
	if data, err := redis.Get(ctx, key).Bytes(); err != nil || json.Unmarshal(data, &blocks) != nil {
		blocks, err = store.Blocks(ctx, db)
		if err != nil {
			return nil, err
		}
		if data, err = json.Marshal(blocks); err == nil {
			_ = redis.Set(ctx, key, data, 5*time.Second).Err()
		}
	}
	now := time.Now()
	return slices.DeleteFunc(blocks, func(b store.Block) bool {
		return b.Expires != nil && !b.Expires.After(now)
	}), nil
}

func Invalidate(redis *redis.Client) {
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if err := redis.Del(ctx, key).Err(); err != nil {
		slog.Warn("invalidate blocklist", "error", err)
	}
}
