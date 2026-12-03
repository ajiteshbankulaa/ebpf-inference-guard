import base64
import json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from django.test import TestCase

from agents_api.cache import set_redis_client


class FakeRedis:
    def __init__(self):
        self.data = {}

    def set(self, key, value):
        self.data[key] = value


def gen_pubkey_b64() -> str:
    raw = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return base64.b64encode(raw).decode("ascii")


class AgentRegistryTests(TestCase):
    def setUp(self):
        self.redis = FakeRedis()
        set_redis_client(self.redis)

    def test_onboard_discover_rotate_and_revoke_write_through(self):
        pub1 = gen_pubkey_b64()
        with self.captureOnCommitCallbacks(execute=True):
            res = self.client.post(
                "/api/v1/agents",
                data=json.dumps({"name": "agent-alpha", "public_key": pub1, "rate_limit_tier": "pro"}),
                content_type="application/json",
            )
        self.assertEqual(res.status_code, 201)
        body = res.json()
        aid = body["agent_id"]
        self.assertEqual(body["max_rpm"], 100)
        cached = json.loads(self.redis.data[f"agent:{aid}"])
        self.assertEqual(cached["public_key"], pub1)
        self.assertEqual(cached["status"], "active")

        disc = self.client.get(f"/api/v1/agents/{aid}")
        self.assertEqual(disc.status_code, 200)
        self.assertEqual(disc.json()["name"], "agent-alpha")

        pub2 = gen_pubkey_b64()
        with self.captureOnCommitCallbacks(execute=True):
            rot = self.client.post(
                f"/api/v1/agents/{aid}/rotate-key",
                data=json.dumps({"public_key": pub2}),
                content_type="application/json",
            )
        self.assertEqual(rot.status_code, 200)
        self.assertEqual(json.loads(self.redis.data[f"agent:{aid}"])["public_key"], pub2)

        with self.captureOnCommitCallbacks(execute=True):
            rev = self.client.post(f"/api/v1/agents/{aid}/revoke")
        self.assertEqual(rev.status_code, 200)
        self.assertEqual(json.loads(self.redis.data[f"agent:{aid}"])["status"], "revoked")

    def test_rejects_invalid_ed25519_key(self):
        res = self.client.post(
            "/api/v1/agents",
            data=json.dumps({"name": "bad-agent", "public_key": "bm90LTMyLWJ5dGVz"}),
            content_type="application/json",
        )
        self.assertEqual(res.status_code, 400)
