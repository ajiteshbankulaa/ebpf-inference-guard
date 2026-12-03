package agentcache

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

var ErrNotFound = errors.New("agent not found in cache")

type AgentRecord struct {
	AgentID       string `json:"agent_id"`
	PublicKey     string `json:"public_key"`
	RateLimitTier string `json:"rate_limit_tier"`
	MaxRPM        int    `json:"max_rpm"`
	Status        string `json:"status"`
}

type Store interface {
	GetAgent(ctx context.Context, agentID string) (*AgentRecord, error)
	CheckAndMarkNonce(ctx context.Context, agentID, nonce string, ttl time.Duration) (bool, error)
	AllowRateLimit(ctx context.Context, agentID string, maxRPM int) (bool, error)
}

type RedisStore struct {
	rdb *redis.Client
}

func NewRedisStore(rdb *redis.Client) *RedisStore {
	return &RedisStore{rdb: rdb}
}

func (s *RedisStore) GetAgent(ctx context.Context, agentID string) (*AgentRecord, error) {
	raw, err := s.rdb.Get(ctx, "agent:"+agentID).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var rec AgentRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *RedisStore) CheckAndMarkNonce(ctx context.Context, agentID, nonce string, ttl time.Duration) (bool, error) {
	return s.rdb.SetNX(ctx, fmt.Sprintf("nonce:%s:%s", agentID, nonce), "1", ttl).Result()
}

func (s *RedisStore) AllowRateLimit(ctx context.Context, agentID string, maxRPM int) (bool, error) {
	if maxRPM <= 0 {
		maxRPM = 10
	}
	bucket := time.Now().UTC().Unix() / 60
	key := fmt.Sprintf("ratelimit:%s:%d", agentID, bucket)
	n, err := s.rdb.Incr(ctx, key).Result()
	if err != nil {
		return false, err
	}
	if n == 1 {
		_ = s.rdb.Expire(ctx, key, 70*time.Second).Err()
	}
	return n <= int64(maxRPM), nil
}
