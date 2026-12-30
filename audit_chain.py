import hashlib
import json
from pathlib import Path

SENSITIVE_KEYS = {"password", "pass", "token", "secret", "cookie", "set-cookie", "authorization", "private_key", "api_key"}

def redact_pii(obj):
    if isinstance(obj, dict):
        return {
            k: "[REDACTED]" if k.lower() in SENSITIVE_KEYS else redact_pii(v)
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [redact_pii(item) for item in obj]
    return obj

def canonical_json(data) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"))

def compute_hash(prev_hash: str, canonical_payload: str) -> str:
    return hashlib.sha256(f"{prev_hash}|{canonical_payload}".encode("utf-8")).hexdigest()

def append_event(path: Path, event_type: str, actor: str, payload: dict, timestamp: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    prev_hash = "GENESIS"
    seq = 1
    if path.exists():
        lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if lines:
            last = json.loads(lines[-1])
            prev_hash = last["hash"]
            seq = last["seq"] + 1

    safe_payload = redact_pii(payload)
    canonical_payload = canonical_json({"seq": seq, "ts": timestamp, "event": event_type, "actor": actor, "payload": safe_payload})
    entry_hash = compute_hash(prev_hash, canonical_payload)

    record = {
        "seq": seq,
        "ts": timestamp,
        "event": event_type,
        "actor": actor,
        "prev_hash": prev_hash,
        "hash": entry_hash,
        "payload": safe_payload,
    }
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, separators=(",", ":")) + "\n")
    return record

def verify_chain(path: Path):
    lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    expected_prev = "GENESIS"
    for idx, line in enumerate(lines):
        row = json.loads(line)
        if row.get("prev_hash") != expected_prev:
            return {"valid": False, "failed_index": idx, "seq": row.get("seq"), "reason": "BROKEN_PREV_HASH"}
        canonical_payload = canonical_json({
            "seq": row["seq"],
            "ts": row["ts"],
            "event": row["event"],
            "actor": row["actor"],
            "payload": row["payload"],
        })
        recomputed = compute_hash(row["prev_hash"], canonical_payload)
        if recomputed != row.get("hash"):
            return {"valid": False, "failed_index": idx, "seq": row.get("seq"), "reason": "HASH_MISMATCH"}
        expected_prev = row["hash"]
    return {"valid": True, "count": len(lines)}
