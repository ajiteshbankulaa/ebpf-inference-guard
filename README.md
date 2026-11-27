# eBPF Inference Guard

A Linux traffic guard for inference services. Inference requests can be expensive to serve, so the project explores how to drop traffic from blocked IPv4 sources before it reaches the application and sample allowed traffic for analysis.

**Benchmark:** 1.16 million packet drops per second (median) with generic XDP on an isolated virtual Ethernet pair on an AWS EKS worker. [Run notes](scripts/benchmark/worker-veth-2026-10-14.md) · [Raw results](scripts/benchmark/worker-veth-2026-10-14.csv)

## How it works

The XDP program checks the IPv4 blocklist and sends a sample of allowed packets to a BPF ring buffer. The Go controller groups those samples into one-second windows by source IP. It uses packet rate, TCP SYN ratio, mean packet size, and variation in packet arrival intervals for threshold-based or decision-tree detection.

The standalone **Go REST API** manages blocklist records, accepts telemetry batches, and queries stored traffic windows. PostgreSQL stores the data, and Redis caches active blocks. **Agent-to-API synchronization is pending.** A separate **L7 admission gateway** uses an estimated token budget to make admission decisions after TLS termination.

## Technologies

| Stack | Role |
| --- | --- |
| C, eBPF/XDP | Kernel packet filtering and ring-buffer telemetry |
| Go, Python | Agent, REST API, and gateway in Go. Offline decision-tree training in Python. |
| PostgreSQL, Redis, Docker Compose | Persistent records, active-block caching, and local development |
| Terraform, Kubernetes, AWS EKS | Cloud infrastructure and agent deployment |
| Prometheus | Agent and gateway metrics |

## Verified results

- **Cloud deployment.** Ran the agent in observation mode on EKS, verified sampled traffic from a test service behind a Network Load Balancer, and exercised the gateway through its Kubernetes Service. [EKS validation](docs/engineering-guide.md#aws-eks-deployment-and-verified-results)
- **Local backend.** Verified block expiry, PostgreSQL fallback during a Redis outage, and telemetry deduplication with eight concurrent submissions of the same batch.

## Quick start

From the repository root, start PostgreSQL and Redis with Docker Compose, then run the API with Go 1.27.2 or later.

```sh
docker compose up -d
go run ./cmd/api
```

Check readiness at `http://127.0.0.1:8080/readyz`. See the [API reference](docs/engineering-guide.md#local-backend) for configuration and endpoints. See the [Linux agent build steps](docs/engineering-guide.md#build-and-check) to try XDP on a test interface, or open the [engineering guide](docs/engineering-guide.md) for training, deployment, and troubleshooting.
