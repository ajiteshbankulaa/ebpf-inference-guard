# eBPF Inference Guard

A packet-to-escrow guard for AI inference services. It filters bad traffic in the Linux kernel with XDP, checks per-agent Ed25519 signatures and token budgets in Go, and settles inference jobs through a FastAPI double-entry ledger orchestrated by Temporal.

**Kernel benchmark:** **1.16M packet drops/sec** (median) using generic XDP on an isolated veth pair on an AWS EKS worker ([run notes](dataplane/scripts/benchmark/worker-veth-2026-10-14.md), [raw CSV](dataplane/scripts/benchmark/worker-veth-2026-10-14.csv)).

## How it fits together

```text
agent -> [XDP / C] -> [Go Gateway] -> Kafka (verified-jobs) -> [FastAPI Ledger + Postgres]
            |              |                                         ^
            |         Redis cache <------ write-through -------------+
            v                                                        |
      1/64 ringbuf -> ML/rule blocks        [Temporal Go Workflow] --+--> [Provider Agent]
```

- **`dataplane/`** — C eBPF/XDP program (`shield.bpf.c`) that drops blocked IPs and malformed 24-byte `IGRD` UDP headers at line rate, plus a Go controller that reads 1/64 ring-buffer samples and runs a Python-trained decision tree to auto-block floods.
- **`gateway-go/`** — Go HTTP gateway (`POST /v1/jobs`, `/v1/admit`) that verifies Ed25519 signatures against Redis, prevents replay nonces, scores token cost, signs receipts, and emits events to Kafka. Also includes the Temporal escrow worker (`cmd/orchestrator`) that locks funds, calls providers, and slashes/refunds on failure.
- **`ledger-fastapi/`** — FastAPI service handling Ed25519 agent onboarding/discovery (write-through to Redis), idempotent double-entry escrow (`hold`, `release`, `slash`) in Postgres, transactional outbox publishing to Kafka, and consumer lag metrics.
- **`agents/` & `deploy/`** — Demo/mock agents, Kubernetes manifests (`shield-system`, `ns-buyer`, `ns-provider` with `NetworkPolicy`), AWS EKS Terraform, and Prometheus/Grafana dashboards.

## Quick start

Start Postgres, Redis, Redpanda (Kafka), Temporal, FastAPI, Go Gateway, Orchestrator, Prometheus, and Grafana:

```sh
docker compose --profile obs up -d --build
```

Run the signed-job demo:

```sh
pip install -r agents/requirements.txt
python agents/demo_agent.py
```

Useful local UIs once running:
- Temporal UI: `http://127.0.0.1:8233`
- Grafana: `http://127.0.0.1:3000`
- Prometheus: `http://127.0.0.1:9090`

## Tests

```sh
cd gateway-go && go test -v ./...
pytest -v ledger-fastapi/test_app.py
docker build -t ebpf-shield:local ./dataplane
```
