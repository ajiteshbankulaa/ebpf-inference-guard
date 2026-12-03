import json
import redis
from django.conf import settings

_client = None


def get_redis_client():
    global _client
    if _client is None:
        _client = redis.Redis.from_url(settings.REDIS_URL, decode_responses=True)
    return _client


def set_redis_client(client) -> None:
    """Allow tests to inject an in-memory Redis stub."""
    global _client
    _client = client


def write_through_agent(agent) -> None:
    payload = {
        "agent_id": str(agent.id),
        "public_key": agent.public_key,
        "rate_limit_tier": agent.rate_limit_tier,
        "max_rpm": agent.max_rpm,
        "status": agent.status,
        "updated_at": agent.updated_at.isoformat(),
    }
    get_redis_client().set(f"agent:{agent.id}", json.dumps(payload, separators=(",", ":")))
