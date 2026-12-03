package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ebpf-inference-guard/gateway-go/internal/agentcache"
	"github.com/ebpf-inference-guard/gateway-go/internal/kafka"
	"github.com/ebpf-inference-guard/gateway-go/internal/signing"
)

type memStore struct {
	agents map[string]*agentcache.AgentRecord
	nonces map[string]bool
	counts map[string]int
}

func (m *memStore) GetAgent(_ context.Context, id string) (*agentcache.AgentRecord, error) {
	if r, ok := m.agents[id]; ok {
		return r, nil
	}
	return nil, agentcache.ErrNotFound
}

func (m *memStore) CheckAndMarkNonce(_ context.Context, id, nonce string, _ time.Duration) (bool, error) {
	k := id + ":" + nonce
	if m.nonces[k] {
		return false, nil
	}
	m.nonces[k] = true
	return true, nil
}

func (m *memStore) AllowRateLimit(_ context.Context, id string, maxRPM int) (bool, error) {
	m.counts[id]++
	return m.counts[id] <= maxRPM, nil
}

type recPub struct{ events []kafka.SettlementEvent }

func (p *recPub) Publish(_ context.Context, ev kafka.SettlementEvent) error {
	p.events = append(p.events, ev)
	return nil
}
func (p *recPub) Close() error { return nil }

func signReq(t *testing.T, priv ed25519.PrivateKey, id, nonce, body string) *http.Request {
	t.Helper()
	ts := fmt.Sprintf("%d", time.Now().UTC().UnixMilli())
	msg, err := signing.SigningPayload(id, ts, nonce, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/jobs", strings.NewReader(body))
	req.Header.Set("X-Agent-ID", id)
	req.Header.Set("X-Timestamp", ts)
	req.Header.Set("X-Nonce", nonce)
	req.Header.Set("X-Signature", base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg)))
	return req
}

func TestSignedJobsFlow(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, rPriv, _ := ed25519.GenerateKey(rand.Reader)
	store := &memStore{
		agents: map[string]*agentcache.AgentRecord{"a-1": {AgentID: "a-1", PublicKey: base64.StdEncoding.EncodeToString(pub), RateLimitTier: "free", MaxRPM: 2, Status: "active"}},
		nonces: map[string]bool{}, counts: map[string]int{},
	}
	kafkaPub := &recPub{}
	s := testServer()
	s.agents, s.publisher, s.receiptKey = store, kafkaPub, rPriv

	res := httptest.NewRecorder()
	s.ServeHTTP(res, signReq(t, priv, "a-1", "n1", `{"prompt":"hello world","model":"llama3","max_tokens":16}`))
	if res.Code != http.StatusOK || len(kafkaPub.events) != 1 {
		t.Fatalf("code=%d events=%d body=%s", res.Code, len(kafkaPub.events), res.Body.String())
	}
	var receipt map[string]any
	_ = json.Unmarshal(res.Body.Bytes(), &receipt)
	if receipt["decision"] != "ALLOW" || receipt["gateway_signature"] == "" {
		t.Fatalf("bad receipt: %v", receipt)
	}

	// Replay same nonce -> 401
	rep := httptest.NewRecorder()
	s.ServeHTTP(rep, signReq(t, priv, "a-1", "n1", `{"prompt":"hello world","model":"llama3","max_tokens":16}`))
	if rep.Code != http.StatusUnauthorized {
		t.Fatalf("replay code=%d want 401", rep.Code)
	}

	// Revoke agent -> 403
	store.agents["a-1"].Status = "revoked"
	rev := httptest.NewRecorder()
	s.ServeHTTP(rev, signReq(t, priv, "a-1", "n2", `{"prompt":"hello","model":"llama3","max_tokens":16}`))
	if rev.Code != http.StatusForbidden {
		t.Fatalf("revoked code=%d want 403", rev.Code)
	}
}
