package kafka

import (
	"context"
	"encoding/json"

	kafkago "github.com/segmentio/kafka-go"
)

type SettlementEvent struct {
	EventID              string  `json:"event_id"`
	ReceiptID            string  `json:"receipt_id"`
	JobID                string  `json:"job_id"`
	AgentID              string  `json:"agent_id"`
	Model                string  `json:"model"`
	Decision             string  `json:"decision"`
	EstimatedInputTokens int     `json:"estimated_input_tokens"`
	RequestedMaxTokens   int     `json:"requested_max_tokens"`
	CostScore            float64 `json:"cost_score"`
	RateLimitTier        string  `json:"rate_limit_tier"`
	VerifiedAtUnixMs     int64   `json:"verified_at_unix_ms"`
	AgentSignature       string  `json:"agent_signature"`
}

type Publisher interface {
	Publish(ctx context.Context, ev SettlementEvent) error
	Close() error
}

type KafkaPublisher struct {
	writer *kafkago.Writer
}

func NewKafkaPublisher(brokers []string, topic string) *KafkaPublisher {
	return &KafkaPublisher{
		writer: &kafkago.Writer{
			Addr:                   kafkago.TCP(brokers...),
			Topic:                  topic,
			AllowAutoTopicCreation: true,
		},
	}
}

func (p *KafkaPublisher) Publish(ctx context.Context, ev SettlementEvent) error {
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	return p.writer.WriteMessages(ctx, kafkago.Message{Key: []byte(ev.AgentID), Value: b})
}

func (p *KafkaPublisher) Close() error { return p.writer.Close() }

type NoopPublisher struct{}

func (NoopPublisher) Publish(context.Context, SettlementEvent) error { return nil }
func (NoopPublisher) Close() error                                   { return nil }
