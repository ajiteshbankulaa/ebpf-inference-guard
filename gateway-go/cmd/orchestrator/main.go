package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/ebpf-inference-guard/gateway-go/internal/workflow"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/worker"
)

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func main() {
	c, err := client.Dial(client.Options{HostPort: env("TEMPORAL_ADDR", "127.0.0.1:7233")})
	if err != nil {
		log.Fatalf("temporal dial: %v", err)
	}
	defer c.Close()

	act := &workflow.Activities{Client: &http.Client{Timeout: 8 * time.Second}, LedgerURL: env("LEDGER_URL", "http://127.0.0.1:8000")}
	w := worker.New(c, workflow.TaskQueue, worker.Options{})
	w.RegisterWorkflow(workflow.EscrowWorkflow)
	w.RegisterActivity(act)
	if err := w.Start(); err != nil {
		log.Fatalf("temporal worker: %v", err)
	}
	defer w.Stop()

	reg := prometheus.NewRegistry()
	dur := prometheus.NewHistogram(prometheus.HistogramOpts{Name: "escrow_workflow_duration_seconds", Help: "Temporal escrow workflow end-to-end duration.", Buckets: prometheus.DefBuckets})
	runs := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "escrow_workflows_total", Help: "Completed Temporal escrow workflows."}, []string{"status"})
	reg.MustRegister(dur, runs)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	mux.HandleFunc("POST /v1/escrow/run", func(w http.ResponseWriter, r *http.Request) {
		var in workflow.EscrowInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.BuyerID == "" || in.ProviderID == "" || in.AmountCents <= 0 {
			http.Error(w, "invalid escrow input", http.StatusBadRequest)
			return
		}
		if in.JobID == "" {
			in.JobID = uuid.NewString()
		}
		start := time.Now()
		run, err := c.ExecuteWorkflow(r.Context(), client.StartWorkflowOptions{ID: "escrow-" + in.JobID, TaskQueue: workflow.TaskQueue}, workflow.EscrowWorkflow, in)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		var out workflow.EscrowResult
		if err := run.Get(r.Context(), &out); err != nil {
			runs.WithLabelValues("error").Inc()
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		dur.Observe(time.Since(start).Seconds())
		runs.WithLabelValues(out.Status).Inc()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	})

	addr := env("ORCHESTRATOR_ADDR", ":8090")
	log.Printf("Temporal orchestrator listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}
