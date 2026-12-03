import base64
import hashlib
import json
import os
import socket
import struct
import time
import uuid
import requests
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

REGISTRY_URL = os.environ.get("REGISTRY_URL", "http://127.0.0.1:8000")
GATEWAY_URL = os.environ.get("GATEWAY_URL", "http://127.0.0.1:8080")


def main():
    priv = Ed25519PrivateKey.generate()
    pub_b64 = base64.b64encode(priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()

    reg = requests.post(
        f"{REGISTRY_URL}/api/v1/agents",
        json={"name": f"demo-{uuid.uuid4().hex[:6]}", "public_key": pub_b64, "rate_limit_tier": "pro"},
        timeout=5,
    )
    reg.raise_for_status()
    agent_id = reg.json()["agent_id"]
    print("Registered agent:", agent_id)

    body = {"job_id": str(uuid.uuid4()), "model": "llama-3-8b", "prompt": "Explain XDP", "max_tokens": 128}
    canon = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    ts, nonce = str(int(time.time() * 1000)), uuid.uuid4().hex
    msg = f"{agent_id}\n{ts}\n{nonce}\n{hashlib.sha256(canon).hexdigest()}".encode()
    sig_b64 = base64.b64encode(priv.sign(msg)).decode()

    res = requests.post(
        f"{GATEWAY_URL}/v1/jobs",
        data=canon,
        headers={
            "Content-Type": "application/json",
            "X-Agent-ID": agent_id,
            "X-Timestamp": ts,
            "X-Nonce": nonce,
            "X-Signature": sig_b64,
        },
        timeout=5,
    )
    print("Gateway status:", res.status_code, res.json())

    # Optional 24-byte IGRD UDP framing packet demo
    if udp_port := int(os.environ.get("GUARD_UDP_PORT", "0")):
        sig_off = 24 + len(canon)
        hdr = struct.pack("!IBBH16s", 0x49475244, 1, 1, sig_off, uuid.UUID(agent_id).bytes)
        pkt = hdr + canon + priv.sign(msg)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(pkt, ("127.0.0.1", udp_port))
        print(f"Sent {len(pkt)}-byte IGRD UDP packet to 127.0.0.1:{udp_port}")


if __name__ == "__main__":
    main()
