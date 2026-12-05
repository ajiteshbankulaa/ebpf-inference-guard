from contextlib import contextmanager
from datetime import datetime, timezone
import json
import sqlite3
import threading
import uuid


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


class LedgerError(Exception):
    def __init__(self, status: int, detail: str):
        self.status = status
        self.detail = detail
        super().__init__(detail)


class _Cursor:
    def __init__(self, raw, pg: bool):
        self.raw = raw
        self.pg = pg

    def execute(self, sql: str, params=()):
        if self.pg:
            sql = sql.replace("?", "%s")
        self.raw.execute(sql, params)
        return self

    def fetchone(self):
        return self.raw.fetchone()

    def fetchall(self):
        return self.raw.fetchall()


class LedgerDB:
    def __init__(self, database_url: str = ""):
        self.pg = database_url.startswith("postgres")
        self._lock = threading.Lock()
        if self.pg:
            import psycopg
            self.conn = psycopg.connect(database_url, autocommit=False)
        else:
            path = database_url or ":memory:"
            self.conn = sqlite3.connect(path, check_same_thread=False)
        self.init_db()

    @contextmanager
    def tx(self):
        with self._lock:
            cur = _Cursor(self.conn.cursor(), self.pg)
            try:
                yield cur
                self.conn.commit()
            except Exception:
                self.conn.rollback()
                raise
            finally:
                cur.raw.close()

    def init_db(self):
        pk = "BIGSERIAL PRIMARY KEY" if self.pg else "INTEGER PRIMARY KEY AUTOINCREMENT"
        stmts = [
            "CREATE TABLE IF NOT EXISTS agents (id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, public_key TEXT NOT NULL, rate_limit_tier TEXT NOT NULL, status TEXT NOT NULL, endpoint_url TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL)",
            f"CREATE TABLE IF NOT EXISTS ledger_entries (id {pk}, tx_id TEXT NOT NULL, account TEXT NOT NULL, amount_cents BIGINT NOT NULL, kind TEXT NOT NULL, created_at TEXT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS escrows (job_id TEXT PRIMARY KEY, buyer_id TEXT NOT NULL, provider_id TEXT NOT NULL, amount_cents BIGINT NOT NULL, status TEXT NOT NULL, updated_at TEXT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS idempotency_keys (key TEXT PRIMARY KEY, status_code INTEGER NOT NULL, response_json TEXT NOT NULL, created_at TEXT NOT NULL)",
            f"CREATE TABLE IF NOT EXISTS outbox_events (id {pk}, topic TEXT NOT NULL, event_key TEXT NOT NULL, payload_json TEXT NOT NULL, published_at TEXT)",
        ]
        with self.tx() as cur:
            for s in stmts:
                cur.execute(s)

    def _row_agent(self, r):
        tiers = {"free": 10, "pro": 100, "enterprise": 1000}
        return {"agent_id": r[0], "name": r[1], "public_key": r[2], "rate_limit_tier": r[3], "max_rpm": tiers.get(r[3], 10), "status": r[4], "endpoint_url": r[5], "updated_at": r[6]}

    def create_agent(self, name: str, pubkey: str, tier: str, endpoint_url: str = "") -> dict:
        aid, now = str(uuid.uuid4()), utcnow()
        try:
            with self.tx() as cur:
                cur.execute("INSERT INTO agents VALUES (?,?,?,?,?,?,?)", (aid, name, pubkey, tier, "active", endpoint_url, now))
        except Exception as exc:
            if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
                raise LedgerError(409, "agent name already exists") from exc
            raise
        return self._row_agent((aid, name, pubkey, tier, "active", endpoint_url, now))

    def get_agent(self, aid: str) -> dict | None:
        with self.tx() as cur:
            r = cur.execute("SELECT id,name,public_key,rate_limit_tier,status,endpoint_url,updated_at FROM agents WHERE id=?", (aid,)).fetchone()
        return self._row_agent(r) if r else None

    def rotate_key(self, aid: str, pubkey: str) -> dict | None:
        with self.tx() as cur:
            cur.execute("UPDATE agents SET public_key=?, updated_at=? WHERE id=?", (pubkey, utcnow(), aid))
            r = cur.execute("SELECT id,name,public_key,rate_limit_tier,status,endpoint_url,updated_at FROM agents WHERE id=?", (aid,)).fetchone()
        return self._row_agent(r) if r else None

    def revoke_agent(self, aid: str) -> dict | None:
        with self.tx() as cur:
            cur.execute("UPDATE agents SET status='revoked', updated_at=? WHERE id=?", (utcnow(), aid))
            r = cur.execute("SELECT id,name,public_key,rate_limit_tier,status,endpoint_url,updated_at FROM agents WHERE id=?", (aid,)).fetchone()
        return self._row_agent(r) if r else None

    def _check_idem(self, cur, key: str):
        r = cur.execute("SELECT status_code, response_json FROM idempotency_keys WHERE key=?", (key,)).fetchone()
        return (r[0], json.loads(r[1])) if r else None

    def _save_idem(self, cur, key: str, status: int, body: dict):
        cur.execute("INSERT INTO idempotency_keys VALUES (?,?,?,?)", (key, status, json.dumps(body), utcnow()))

    def _post_pair(self, cur, debit_acct: str, credit_acct: str, amount: int, kind: str, now: str):
        tx = str(uuid.uuid4())
        cur.execute("INSERT INTO ledger_entries(tx_id,account,amount_cents,kind,created_at) VALUES (?,?,?,?,?)", (tx, debit_acct, -amount, kind, now))
        cur.execute("INSERT INTO ledger_entries(tx_id,account,amount_cents,kind,created_at) VALUES (?,?,?,?,?)", (tx, credit_acct, amount, kind, now))

    def _outbox(self, cur, job_id: str, event_type: str, payload: dict):
        cur.execute("INSERT INTO outbox_events(topic,event_key,payload_json,published_at) VALUES (?,?,?,NULL)", ("ledger-events", job_id, json.dumps({"event_type": event_type, **payload})))

    def fund_account(self, account: str, amount_cents: int) -> int:
        if amount_cents <= 0:
            raise LedgerError(400, "amount_cents must be positive")
        with self.tx() as cur:
            self._post_pair(cur, "system:mint", account, amount_cents, "FUND", utcnow())
            return cur.execute("SELECT COALESCE(SUM(amount_cents),0) FROM ledger_entries WHERE account=?", (account,)).fetchone()[0]

    def get_balance(self, account: str) -> int:
        with self.tx() as cur:
            return cur.execute("SELECT COALESCE(SUM(amount_cents),0) FROM ledger_entries WHERE account=?", (account,)).fetchone()[0]

    def escrow_hold(self, idem_key: str, job_id: str, buyer_id: str, provider_id: str, amount_cents: int):
        if amount_cents <= 0:
            raise LedgerError(400, "amount_cents must be positive")
        with self.tx() as cur:
            if hit := self._check_idem(cur, idem_key):
                return hit
            if cur.execute("SELECT 1 FROM escrows WHERE job_id=?", (job_id,)).fetchone():
                raise LedgerError(409, "escrow already exists for job_id")
            buyer_acct = f"buyer:{buyer_id}"
            bal = cur.execute("SELECT COALESCE(SUM(amount_cents),0) FROM ledger_entries WHERE account=?", (buyer_acct,)).fetchone()[0]
            if bal < amount_cents:
                raise LedgerError(402, "insufficient buyer balance")
            now = utcnow()
            self._post_pair(cur, buyer_acct, f"escrow:{job_id}", amount_cents, "HOLD", now)
            cur.execute("INSERT INTO escrows VALUES (?,?,?,?,?,?)", (job_id, buyer_id, provider_id, amount_cents, "HELD", now))
            resp = {"job_id": job_id, "buyer_id": buyer_id, "provider_id": provider_id, "amount_cents": amount_cents, "status": "HELD"}
            self._outbox(cur, job_id, "ESCROW_HELD", resp)
            self._save_idem(cur, idem_key, 201, resp)
            return 201, resp

    def escrow_release(self, idem_key: str, job_id: str):
        with self.tx() as cur:
            if hit := self._check_idem(cur, idem_key):
                return hit
            row = cur.execute("SELECT buyer_id,provider_id,amount_cents,status FROM escrows WHERE job_id=?", (job_id,)).fetchone()
            if not row:
                raise LedgerError(404, "escrow not found")
            if row[3] != "HELD":
                raise LedgerError(409, f"escrow already {row[3]}")
            now = utcnow()
            self._post_pair(cur, f"escrow:{job_id}", f"provider:{row[1]}", row[2], "RELEASE", now)
            cur.execute("UPDATE escrows SET status='RELEASED', updated_at=? WHERE job_id=?", (now, job_id))
            resp = {"job_id": job_id, "provider_id": row[1], "amount_cents": row[2], "status": "RELEASED"}
            self._outbox(cur, job_id, "ESCROW_RELEASED", resp)
            self._save_idem(cur, idem_key, 200, resp)
            return 200, resp

    def escrow_slash(self, idem_key: str, job_id: str, slash_bps: int = 2000):
        if slash_bps < 0 or slash_bps > 10000:
            raise LedgerError(400, "slash_bps must be 0..10000")
        with self.tx() as cur:
            if hit := self._check_idem(cur, idem_key):
                return hit
            row = cur.execute("SELECT buyer_id,provider_id,amount_cents,status FROM escrows WHERE job_id=?", (job_id,)).fetchone()
            if not row:
                raise LedgerError(404, "escrow not found")
            if row[3] != "HELD":
                raise LedgerError(409, f"escrow already {row[3]}")
            now, amt = utcnow(), row[2]
            slash = (amt * slash_bps) // 10000
            refund = amt - slash
            if refund > 0:
                self._post_pair(cur, f"escrow:{job_id}", f"buyer:{row[0]}", refund, "REFUND", now)
            if slash > 0:
                self._post_pair(cur, f"escrow:{job_id}", "treasury:slash", slash, "SLASH", now)
            cur.execute("UPDATE escrows SET status='SLASHED', updated_at=? WHERE job_id=?", (now, job_id))
            resp = {"job_id": job_id, "refunded_cents": refund, "slashed_cents": slash, "status": "SLASHED"}
            self._outbox(cur, job_id, "ESCROW_SLASHED", resp)
            self._save_idem(cur, idem_key, 200, resp)
            return 200, resp

    def fetch_pending_outbox(self, limit: int = 20):
        with self.tx() as cur:
            return cur.execute("SELECT id,topic,event_key,payload_json FROM outbox_events WHERE published_at IS NULL ORDER BY id LIMIT ?", (limit,)).fetchall()

    def mark_outbox_published(self, ids: list[int]):
        now = utcnow()
        with self.tx() as cur:
            for oid in ids:
                cur.execute("UPDATE outbox_events SET published_at=? WHERE id=?", (now, oid))

    def count_pending_outbox(self) -> int:
        with self.tx() as cur:
            return cur.execute("SELECT COUNT(*) FROM outbox_events WHERE published_at IS NULL").fetchone()[0]

    def global_ledger_sum(self) -> int:
        with self.tx() as cur:
            return cur.execute("SELECT COALESCE(SUM(amount_cents),0) FROM ledger_entries").fetchone()[0]
