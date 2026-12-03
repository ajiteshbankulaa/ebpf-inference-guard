# Settlement Ledger (Spring Boot — Phase 4)

Placeholder service for Phase 4 of `ebpfInferenceGuard`:
- Consumes verified `SettlementEvent` messages from the `verified-jobs` Kafka topic (defined in `../contracts/proto/inferenceguard/v1/protocol.proto`).
- Persists append-only usage/billing ledger entries to PostgreSQL with idempotency on `event_id`.
