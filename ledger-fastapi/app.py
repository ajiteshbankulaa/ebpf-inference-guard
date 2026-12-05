import asyncio
import base64
from contextlib import asynccontextmanager, suppress
import json
import os
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import FastAPI, Header, HTTPException, Response
from fastapi.responses import JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, generate_latest
from pydantic import BaseModel
import redis

from db import LedgerDB, LedgerError

TIER_LIMITS = {"free": 10, "pro": 100, "enterprise": 1000}
LAG_GAUGE = Gauge("ledger_kafka_consumer_lag", "Estimated Kafka consumer lag on verified-jobs")
OUTBOX_GAUGE = Gauge("ledger_outbox_pending", "Unpublished events waiting in transactional outbox")
ESCROW_OPS = Counter("ledger_escrow_ops_total", "Escrow state transitions", ["op"])

_db: LedgerDB | None = None
_redis = None


def get_db() -> LedgerDB:
    global _db
    if _db is None:
        _db = LedgerDB(os.environ.get("DATABASE_URL", ""))
    return _db


def get_redis():
    global _redis
    if _redis is None:
        _redis = redis.Redis.from_url(os.environ.get("REDIS_URL", "redis://127.0.0.1:6379/0"), decode_responses=True)
    return _redis


def write_through_agent(agent: dict):
    get_redis().set(f"agent:{agent['agent_id']}", json.dumps(agent, separators=(",", ":")))


def validate_ed25519_key(raw_b64: str) -> str:
    raw = base64.b64decode(raw_b64.strip(), validate=True)
    if len(raw) != 32:
        raise ValueError("Ed25519 public_key must decode to 32 bytes")
    Ed25519PublicKey.from_public_bytes(raw)
    return base64.b64encode(raw).decode("ascii")


async def _kafka_loops(brokers: str):
    from aiokafka import AIOKafkaConsumer, AIOKafkaProducer
    producer = AIOKafkaProducer(bootstrap_servers=brokers)
    consumer = AIOKafkaConsumer("verified-jobs", bootstrap_servers=brokers, group_id="ledger-fastapi")
    await producer.start()
    await consumer.start()
    try:
        while True:
            rows = get_db().fetch_pending_outbox()
            sent = []
            for oid, topic, key, payload in rows:
                await producer.send_and_wait(topic, payload.encode(), key=key.encode())
                sent.append(oid)
            if sent:
                get_db().mark_outbox_published(sent)
            OUTBOX_GAUGE.set(get_db().count_pending_outbox())
            batch = await consumer.getmany(timeout_ms=500, max_records=20)
            parts = list(consumer.assignment())
            if parts:
                ends = await consumer.end_offsets(parts)
                lag = sum(max(0, ends[tp] - await consumer.position(tp)) for tp in parts)
                LAG_GAUGE.set(lag)
            _ = batch
            await asyncio.sleep(0.5)
    finally:
        await consumer.stop()
        await producer.stop()


@asynccontextmanager
async def lifespan(_: FastAPI):
    get_db()
    OUTBOX_GAUGE.set(get_db().count_pending_outbox())
    brokers = os.environ.get("KAFKA_BROKERS", "")
    task = asyncio.create_task(_kafka_loops(brokers)) if brokers else None
    yield
    if task:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task


app = FastAPI(title="InferenceGuard Ledger & Discovery", lifespan=lifespan)


class AgentCreate(BaseModel):
    name: str
    public_key: str
    rate_limit_tier: str = "free"
    endpoint_url: str = ""


class KeyRotate(BaseModel):
    public_key: str


class FundReq(BaseModel):
    amount_cents: int


class HoldReq(BaseModel):
    job_id: str
    buyer_id: str
    provider_id: str
    amount_cents: int


class JobRef(BaseModel):
    job_id: str
    slash_bps: int = 2000


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.get("/metrics")
def metrics():
    OUTBOX_GAUGE.set(get_db().count_pending_outbox())
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.post("/api/v1/agents", status_code=201)
def register_agent(req: AgentCreate):
    if not req.name.strip() or req.rate_limit_tier not in TIER_LIMITS:
        raise HTTPException(400, "valid name and tier (free|pro|enterprise) required")
    try:
        pub = validate_ed25519_key(req.public_key)
        agent = get_db().create_agent(req.name.strip(), pub, req.rate_limit_tier, req.endpoint_url)
    except LedgerError as exc:
        raise HTTPException(exc.status, exc.detail)
    except Exception as exc:
        raise HTTPException(400, str(exc))
    write_through_agent(agent)
    return agent


@app.get("/api/v1/agents/{agent_id}")
def get_agent(agent_id: str):
    agent = get_db().get_agent(agent_id)
    if not agent:
        raise HTTPException(404, "agent not found")
    write_through_agent(agent)
    return agent


@app.post("/api/v1/agents/{agent_id}/rotate-key")
def rotate_key(agent_id: str, req: KeyRotate):
    try:
        pub = validate_ed25519_key(req.public_key)
    except Exception as exc:
        raise HTTPException(400, str(exc))
    agent = get_db().rotate_key(agent_id, pub)
    if not agent:
        raise HTTPException(404, "agent not found")
    write_through_agent(agent)
    return agent


@app.post("/api/v1/agents/{agent_id}/revoke")
def revoke_agent(agent_id: str):
    agent = get_db().revoke_agent(agent_id)
    if not agent:
        raise HTTPException(404, "agent not found")
    write_through_agent(agent)
    return agent


@app.post("/api/v1/accounts/{account}/fund")
def fund(account: str, req: FundReq):
    try:
        bal = get_db().fund_account(account, req.amount_cents)
    except LedgerError as exc:
        raise HTTPException(exc.status, exc.detail)
    return {"account": account, "balance_cents": bal}


@app.get("/api/v1/accounts/{account}/balance")
def balance(account: str):
    return {"account": account, "balance_cents": get_db().get_balance(account)}


def _run_idem(idem_key: str | None, op_name: str, fn):
    if not idem_key:
        raise HTTPException(400, "Idempotency-Key header required")
    try:
        status, body = fn(idem_key)
    except LedgerError as exc:
        raise HTTPException(exc.status, exc.detail)
    ESCROW_OPS.labels(op=op_name).inc()
    OUTBOX_GAUGE.set(get_db().count_pending_outbox())
    return JSONResponse(body, status_code=status)


@app.post("/api/v1/escrow/hold")
def hold(req: HoldReq, idempotency_key: str | None = Header(default=None, alias="Idempotency-Key")):
    return _run_idem(idempotency_key, "hold", lambda k: get_db().escrow_hold(k, req.job_id, req.buyer_id, req.provider_id, req.amount_cents))


@app.post("/api/v1/escrow/release")
def release(req: JobRef, idempotency_key: str | None = Header(default=None, alias="Idempotency-Key")):
    return _run_idem(idempotency_key, "release", lambda k: get_db().escrow_release(k, req.job_id))


@app.post("/api/v1/escrow/slash")
def slash(req: JobRef, idempotency_key: str | None = Header(default=None, alias="Idempotency-Key")):
    return _run_idem(idempotency_key, "slash", lambda k: get_db().escrow_slash(k, req.job_id, req.slash_bps))
