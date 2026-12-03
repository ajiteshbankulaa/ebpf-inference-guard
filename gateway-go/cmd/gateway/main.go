package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ebpf-inference-guard/gateway-go/internal/agentcache"
	"github.com/ebpf-inference-guard/gateway-go/internal/kafka"
	"github.com/ebpf-inference-guard/gateway-go/internal/signing"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/redis/go-redis/v9"
)

const maxRequestBytes = 1 << 20

type admissionRequest struct {
	Model     string `json:"model"`
	Prompt    string `json:"prompt"`
	MaxTokens int    `json:"max_tokens"`
}

type admissionResponse struct {
	ID                   string  `json:"id"`
	Model                string  `json:"model"`
	Decision             string  `json:"decision"`
	RequestBytes         int     `json:"request_bytes"`
	EstimatedInputTokens int     `json:"estimated_input_tokens"`
	RequestedMaxTokens   int     `json:"requested_max_tokens"`
	ConcurrentRequests   int     `json:"concurrent_requests"`
	CostScore            float64 `json:"cost_score"`
}

type labelLimiter struct {
	mu   sync.Mutex
	seen map[string]struct{}
	max  int
}

func newLabelLimiter(max int) *labelLimiter {
	return &labelLimiter{seen: make(map[string]struct{}), max: max}
}

func (l *labelLimiter) label(raw string) string {
	if raw == "" {
		return "unknown"
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.seen[raw]; ok {
		return raw
	}
	if len(l.seen) >= l.max {
		return "other"
	}
	l.seen[raw] = struct{}{}
	return raw
}

type gatewayMetrics struct {
	registry     *prometheus.Registry
	requests     *prometheus.CounterVec
	requestBytes prometheus.Histogram
	inputTokens  prometheus.Histogram
	maxOutput    prometheus.Histogram
	inFlight     prometheus.Gauge
	byTenant     *prometheus.CounterVec
	bySource     *prometheus.CounterVec
	tenants      *labelLimiter
	sources      *labelLimiter
}

func newGatewayMetrics() *gatewayMetrics {
	g := &gatewayMetrics{registry: prometheus.NewRegistry()}
	g.requests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "shield_gateway_requests_total", Help: "Admission decisions by outcome.",
	}, []string{"decision"})
	g.requestBytes = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name: "shield_gateway_request_bytes", Help: "Request body size in bytes.",
		Buckets: prometheus.ExponentialBuckets(128, 2, 14),
	})
	g.inputTokens = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name: "shield_gateway_estimated_input_tokens", Help: "Estimated input token count (UTF-8 bytes divided by four).",
		Buckets: prometheus.ExponentialBuckets(1, 2, 16),
	})
	g.maxOutput = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name: "shield_gateway_requested_max_output_tokens", Help: "Requested max_tokens value.",
		Buckets: prometheus.ExponentialBuckets(1, 2, 16),
	})
	g.inFlight = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "shield_gateway_concurrent_requests", Help: "Requests currently being admitted.",
	})
	g.byTenant = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "shield_gateway_requests_by_tenant_total", Help: "Admission requests grouped by tenant.",
	}, []string{"tenant"})
	g.bySource = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "shield_gateway_requests_by_source_ip_total", Help: "Admission requests grouped by observed remote IP.",
	}, []string{"source_ip"})
	g.tenants = newLabelLimiter(128)
	g.sources = newLabelLimiter(256)
	g.registry.MustRegister(g.requests, g.requestBytes, g.inputTokens, g.maxOutput, g.inFlight, g.byTenant, g.bySource)
	return g
}

type server struct {
	maxOutputTokens int
	maxCostScore    float64
	alpha           float64
	beta            float64
	semaphore       chan struct{}
	metrics         *gatewayMetrics
	agents          agentcache.Store
	publisher       kafka.Publisher
	receiptKey      ed25519.PrivateKey
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/healthz":
		w.WriteHeader(http.StatusNoContent)
		return
	case "/shield/metrics":
		promhttp.HandlerFor(s.metrics.registry, promhttp.HandlerOpts{}).ServeHTTP(w, r)
		return
	case "/v1/admit", "/v1/jobs":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
	default:
		http.NotFound(w, r)
		return
	}

	select {
	case s.semaphore <- struct{}{}:
		defer func() {
			<-s.semaphore
			s.metrics.inFlight.Set(float64(len(s.semaphore)))
		}()
	default:
		s.metrics.requests.WithLabelValues("busy").Inc()
		http.Error(w, "gateway at concurrency limit", http.StatusServiceUnavailable)
		return
	}
	active := len(s.semaphore)
	s.metrics.inFlight.Set(float64(active))

	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		status := http.StatusBadRequest
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			status = http.StatusRequestEntityTooLarge
		}
		s.metrics.requests.WithLabelValues("invalid").Inc()
		http.Error(w, "invalid request body", status)
		return
	}
	if r.URL.Path == "/v1/jobs" {
		s.handleSignedJob(w, r, body, active)
		return
	}

	var input admissionRequest
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || decoder.Decode(new(any)) != io.EOF {
		s.metrics.requests.WithLabelValues("invalid").Inc()
		http.Error(w, "expected one valid JSON request", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(input.Model) == "" || len(input.Model) > 128 || input.Prompt == "" || input.MaxTokens < 1 || input.MaxTokens > s.maxOutputTokens {
		s.metrics.requests.WithLabelValues("invalid").Inc()
		http.Error(w, fmt.Sprintf("model, prompt, or max_tokens is invalid (max_tokens must be 1..%d)", s.maxOutputTokens), http.StatusUnprocessableEntity)
		return
	}

	inputTokens := (len([]byte(input.Prompt)) + 3) / 4
	score := float64(inputTokens) + s.alpha*float64(input.MaxTokens) + s.beta*float64(active)
	decision := "allow"
	status := http.StatusOK
	if score > s.maxCostScore {
		decision = "reject"
		status = http.StatusTooManyRequests
	}
	s.metrics.requestBytes.Observe(float64(len(body)))
	s.metrics.inputTokens.Observe(float64(inputTokens))
	s.metrics.maxOutput.Observe(float64(input.MaxTokens))
	s.metrics.requests.WithLabelValues(decision).Inc()
	tenant := s.metrics.tenants.label(r.Header.Get("X-Tenant-ID"))
	s.metrics.byTenant.WithLabelValues(tenant).Inc()
	s.metrics.bySource.WithLabelValues(s.metrics.sources.label(remoteIP(r.RemoteAddr))).Inc()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(admissionResponse{
		ID: fmt.Sprintf("admit-%d", time.Now().UnixNano()), Model: input.Model,
		Decision: decision, RequestBytes: len(body), EstimatedInputTokens: inputTokens,
		RequestedMaxTokens: input.MaxTokens, ConcurrentRequests: active, CostScore: score,
	})
}

func remoteIP(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	parsed, err := netip.ParseAddr(host)
	if err != nil {
		return "unknown"
	}
	return parsed.Unmap().String()
}

func main() {
	listen := flag.String("listen", ":8080", "HTTP listen address")
	metricsAddr := flag.String("metrics-listen", ":9101", "Prometheus metrics listen address")
	maxOutput := flag.Int("max-output-tokens", 32768, "Maximum accepted max_tokens")
	maxConcurrent := flag.Int("max-concurrent", 128, "Maximum concurrent admission requests")
	maxScore := flag.Float64("max-cost-score", 20000, "Maximum admitted estimated cost score")
	alpha := flag.Float64("output-weight", 0.25, "Weight for requested output tokens in the score")
	beta := flag.Float64("concurrency-weight", 8, "Weight for concurrent requests in the score")
	redisURL := flag.String("redis-url", os.Getenv("REDIS_URL"), "Redis URL for agent public key cache")
	kafkaBrokers := flag.String("kafka-brokers", os.Getenv("KAFKA_BROKERS"), "Comma-separated Kafka brokers")
	kafkaTopic := flag.String("kafka-topic", "verified-jobs", "Kafka topic for verified SettlementEvents")
	flag.Parse()
	if *maxOutput < 1 || *maxConcurrent < 1 || *maxScore <= 0 || *alpha < 0 || *beta < 0 {
		log.Fatal("token, concurrency, and score limits must be positive; score weights cannot be negative")
	}

	var agentStore agentcache.Store
	if *redisURL != "" {
		cfg, err := redis.ParseURL(*redisURL)
		if err != nil {
			log.Fatalf("invalid redis-url: %v", err)
		}
		agentStore = agentcache.NewRedisStore(redis.NewClient(cfg))
	}
	var pub kafka.Publisher = kafka.NoopPublisher{}
	if *kafkaBrokers != "" {
		pub = kafka.NewKafkaPublisher(strings.Split(*kafkaBrokers, ","), *kafkaTopic)
		defer pub.Close()
	}
	_, receiptPriv, _ := ed25519.GenerateKey(rand.Reader)

	metrics := newGatewayMetrics()
	app := &server{
		maxOutputTokens: *maxOutput, maxCostScore: *maxScore,
		alpha: *alpha, beta: *beta, semaphore: make(chan struct{}, *maxConcurrent), metrics: metrics,
		agents: agentStore, publisher: pub, receiptKey: receiptPriv,
	}
	appServer := &http.Server{Addr: *listen, Handler: app, ReadHeaderTimeout: 5 * time.Second}
	metricsServer := &http.Server{Addr: *metricsAddr, Handler: app, ReadHeaderTimeout: 5 * time.Second}
	errs := make(chan error, 2)
	go func() { errs <- appServer.ListenAndServe() }()
	go func() { errs <- metricsServer.ListenAndServe() }()
	select {
	case err := <-errs:
		if err != nil && err != http.ErrServerClosed {
			log.Fatal(err)
		}
	case <-waitSignal():
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = appServer.Shutdown(ctx)
	_ = metricsServer.Shutdown(ctx)
}

func (s *server) handleSignedJob(w http.ResponseWriter, r *http.Request, body []byte, active int) {
	if s.agents == nil {
		http.Error(w, "agent store not configured", http.StatusServiceUnavailable)
		return
	}
	agentID, tsStr, nonce, sig := r.Header.Get("X-Agent-ID"), r.Header.Get("X-Timestamp"), r.Header.Get("X-Nonce"), r.Header.Get("X-Signature")
	if agentID == "" || tsStr == "" || nonce == "" || sig == "" {
		http.Error(w, "missing X-Agent-ID, X-Timestamp, X-Nonce, or X-Signature", http.StatusUnauthorized)
		return
	}
	tsMs, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil || time.Since(time.UnixMilli(tsMs)).Abs() > 5*time.Minute {
		http.Error(w, "timestamp expired or invalid", http.StatusUnauthorized)
		return
	}
	rec, err := s.agents.GetAgent(r.Context(), agentID)
	if err != nil {
		http.Error(w, "unknown agent", http.StatusUnauthorized)
		return
	}
	if rec.Status != "active" {
		http.Error(w, "agent revoked", http.StatusForbidden)
		return
	}
	if err := signing.VerifyRequest(rec.PublicKey, sig, agentID, tsStr, nonce, body); err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	fresh, err := s.agents.CheckAndMarkNonce(r.Context(), agentID, nonce, 5*time.Minute)
	if err != nil || !fresh {
		http.Error(w, "replayed nonce", http.StatusUnauthorized)
		return
	}
	allowed, err := s.agents.AllowRateLimit(r.Context(), agentID, rec.MaxRPM)
	if err != nil || !allowed {
		http.Error(w, "agent rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	var job struct {
		JobID     string `json:"job_id"`
		Model     string `json:"model"`
		Prompt    string `json:"prompt"`
		MaxTokens int    `json:"max_tokens"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(&job); err != nil || strings.TrimSpace(job.Model) == "" || job.Prompt == "" || job.MaxTokens < 1 || job.MaxTokens > s.maxOutputTokens {
		http.Error(w, "invalid job request payload", http.StatusUnprocessableEntity)
		return
	}
	if job.JobID == "" {
		job.JobID = uuid.NewString()
	}
	inTok := (len([]byte(job.Prompt)) + 3) / 4
	score := float64(inTok) + s.alpha*float64(job.MaxTokens) + s.beta*float64(active)
	decision, status := "ALLOW", http.StatusOK
	if score > s.maxCostScore {
		decision, status = "REJECT", http.StatusTooManyRequests
	}
	nowMs := time.Now().UTC().UnixMilli()
	receiptID := uuid.NewString()
	summary := fmt.Sprintf("%s|%s|%s|%s|%d|%d|%d", receiptID, job.JobID, agentID, decision, inTok, job.MaxTokens, nowMs)
	gwSig := ""
	if len(s.receiptKey) == ed25519.PrivateKeySize {
		gwSig = signing.SignReceipt(s.receiptKey, summary)
	} else {
		gwSig = base64.StdEncoding.EncodeToString([]byte("unsigned-dev"))
	}
	if s.publisher != nil {
		_ = s.publisher.Publish(r.Context(), kafka.SettlementEvent{
			EventID: uuid.NewString(), ReceiptID: receiptID, JobID: job.JobID, AgentID: agentID,
			Model: job.Model, Decision: decision, EstimatedInputTokens: inTok, RequestedMaxTokens: job.MaxTokens,
			CostScore: score, RateLimitTier: rec.RateLimitTier, VerifiedAtUnixMs: nowMs, AgentSignature: sig,
		})
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"receipt_id": receiptID, "job_id": job.JobID, "agent_id": agentID, "decision": decision,
		"estimated_input_tokens": inTok, "requested_max_tokens": job.MaxTokens, "cost_score": score,
		"issued_at_unix_ms": nowMs, "gateway_signature": gwSig,
	})
}

func waitSignal() <-chan struct{} {
	ch := make(chan struct{})
	go func() {
		c := make(chan os.Signal, 1)
		signal.Notify(c, syscall.SIGINT, syscall.SIGTERM)
		<-c
		signal.Stop(c)
		close(ch)
	}()
	return ch
}
