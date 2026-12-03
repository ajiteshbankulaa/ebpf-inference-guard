import base64
import uuid
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from django.db import models

TIER_LIMITS = {"free": 10, "pro": 100, "enterprise": 1000}


def validate_ed25519_key(raw_b64: str) -> str:
    """Validate and return canonical base64 for a 32-byte Ed25519 public key."""
    if not isinstance(raw_b64, str) or not raw_b64.strip():
        raise ValueError("public_key is required")
    raw = base64.b64decode(raw_b64.strip(), validate=True)
    if len(raw) != 32:
        raise ValueError("Ed25519 public_key must decode to exactly 32 bytes")
    Ed25519PublicKey.from_public_bytes(raw)
    return base64.b64encode(raw).decode("ascii")


class Agent(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=128, unique=True)
    public_key = models.CharField(max_length=64)
    rate_limit_tier = models.CharField(
        max_length=16,
        choices=[(k, k) for k in TIER_LIMITS],
        default="free",
    )
    status = models.CharField(
        max_length=16,
        choices=[("active", "active"), ("revoked", "revoked")],
        default="active",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    @property
    def max_rpm(self) -> int:
        return TIER_LIMITS.get(self.rate_limit_tier, 10)

    def to_dict(self) -> dict:
        return {
            "agent_id": str(self.id),
            "name": self.name,
            "public_key": self.public_key,
            "rate_limit_tier": self.rate_limit_tier,
            "max_rpm": self.max_rpm,
            "status": self.status,
            "updated_at": self.updated_at.isoformat(),
        }
