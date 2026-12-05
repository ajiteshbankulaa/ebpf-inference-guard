import base64
import json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

import app as ledger_app
from db import LedgerDB


class FakeRedis:
    def __init__(self):
        self.data = {}

    def set(self, key, value):
        self.data[key] = value


def gen_pub() -> str:
    raw = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return base64.b64encode(raw).decode("ascii")


def setup_client():
    ledger_app._db = LedgerDB(":memory:")
    fake = FakeRedis()
    ledger_app._redis = fake
    return TestClient(ledger_app.app), fake


def test_discovery_and_redis_write_through():
    client, fake = setup_client()
    pub = gen_pub()
    r = client.post("/api/v1/agents", json={"name": "prov-1", "public_key": pub, "rate_limit_tier": "pro", "endpoint_url": "http://provider:8081"})
    assert r.status_code == 201
    aid = r.json()["agent_id"]
    assert json.loads(fake.data[f"agent:{aid}"])["endpoint_url"] == "http://provider:8081"
    assert client.get(f"/api/v1/agents/{aid}").status_code == 200
    assert client.post(f"/api/v1/agents/{aid}/revoke").json()["status"] == "revoked"
    assert client.post("/api/v1/agents", json={"name": "bad", "public_key": "nope"}).status_code == 400


def test_double_entry_escrow_idempotency_release_and_slash():
    client, _ = setup_client()
    assert client.post("/api/v1/accounts/buyer:b1/fund", json={"amount_cents": 1000}).json()["balance_cents"] == 1000

    # Hold + idempotent retry must not double-charge
    h1 = client.post("/api/v1/escrow/hold", headers={"Idempotency-Key": "k-hold-1"}, json={"job_id": "j1", "buyer_id": "b1", "provider_id": "p1", "amount_cents": 400})
    h2 = client.post("/api/v1/escrow/hold", headers={"Idempotency-Key": "k-hold-1"}, json={"job_id": "j1", "buyer_id": "b1", "provider_id": "p1", "amount_cents": 400})
    assert h1.status_code == 201 and h2.status_code == 201
    assert client.get("/api/v1/accounts/buyer:b1/balance").json()["balance_cents"] == 600

    rel = client.post("/api/v1/escrow/release", headers={"Idempotency-Key": "k-rel-1"}, json={"job_id": "j1"})
    assert rel.status_code == 200
    assert client.get("/api/v1/accounts/provider:p1/balance").json()["balance_cents"] == 400

    # Second job disputed & slashed (20% slash -> 80% refund)
    assert client.post("/api/v1/escrow/hold", headers={"Idempotency-Key": "k-hold-2"}, json={"job_id": "j2", "buyer_id": "b1", "provider_id": "p1", "amount_cents": 500}).status_code == 201
    sl = client.post("/api/v1/escrow/slash", headers={"Idempotency-Key": "k-slash-2"}, json={"job_id": "j2"})
    assert sl.json()["refunded_cents"] == 400 and sl.json()["slashed_cents"] == 100
    assert client.get("/api/v1/accounts/buyer:b1/balance").json()["balance_cents"] == 500
    assert client.get("/api/v1/accounts/treasury:slash/balance").json()["balance_cents"] == 100
    assert ledger_app.get_db().global_ledger_sum() == 0
    assert ledger_app.get_db().count_pending_outbox() == 4
    m = client.get("/metrics")
    assert m.status_code == 200 and "ledger_kafka_consumer_lag" in m.text
