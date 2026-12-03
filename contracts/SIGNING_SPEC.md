# Protocol Signing & Framing Specification (v1)

## 1. L7 HTTP Request Signing (`POST /v1/jobs`)
Required headers:
- `X-Agent-ID`: Agent UUID string
- `X-Timestamp`: Unix epoch milliseconds (accepted within `±300s` of gateway UTC time)
- `X-Nonce`: Unique per-request string (replay-checked for 300s in Redis)
- `X-Signature`: Standard base64-encoded 64-byte Ed25519 signature

Canonical signing input (UTF-8):
```text
{agent_id}\n{timestamp}\n{nonce}\n{sha256_hex(canonical_json(body))}
```
Canonical JSON: UTF-8 JSON with lexicographically sorted object keys and no extra whitespace (`separators=(",", ":")` in Python, `encoding/json.Marshal` on `any` in Go).

## 2. Gateway Receipt Signing (`SignedReceipt`)
The gateway signs `{receipt_id}|{job_id}|{agent_id}|{decision}|{estimated_input_tokens}|{requested_max_tokens}|{issued_at_unix_ms}` with its Ed25519 key and attaches base64 `gateway_signature`.

## 3. L4 UDP Custom Framing Header (`24 bytes`, big-endian)
Inspected at line rate by XDP (`dataplane/bpf/shield.bpf.c`) on the configured `guard_udp_port`:
- `0..3` (`4B`): `magic` = `0x49475244` (`"IGRD"`)
- `4` (`1B`): `version` = `0x01`
- `5` (`1B`): `flags` (bit 0 = `has_signature`, must be `1`)
- `6..7` (`2B`): `sig_offset` (offset from UDP payload byte 0 to 64B Ed25519 signature; must be `>= 25`)
- `8..23` (`16B`): `agent_id` (16-byte UUID, non-zero)
- `[24 .. sig_offset)`: payload (`>= 1` byte)
- `[sig_offset .. sig_offset+64)`: 64-byte Ed25519 signature
