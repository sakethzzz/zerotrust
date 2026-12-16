from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import secrets
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ZERO = "0" * 64
DECISIONS = {"ALLOW", "MONITOR", "STEP_UP", "BLOCK"}
REQUIRED_FIELDS = ("seq", "ts", "run_id", "agent", "tool", "decision", "reason")
_AUDIT_LOCK = threading.RLock()

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback uses the in-process lock.
    fcntl = None


def _canonical(obj: dict[str, Any]) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str
    ).encode("utf-8")


def _key_path(path: Path) -> Path:
    return path.with_name(path.name + ".key")


def _head_path(path: Path) -> Path:
    return path.with_name(path.name + ".head")


def _derive_key(secret: str) -> bytes:
    return hashlib.sha256(b"AegisGate-Audit-HMAC-v1:" + secret.encode("utf-8")).digest()


def _load_key(path: Path, create: bool = False) -> bytes:
    configured = os.getenv("ZT_AUDIT_HMAC_KEY") or os.getenv("SENTINEL_BROKER_TOKEN")
    if configured:
        return _derive_key(configured)

    # Persist a broker-only random key beside the log when no secret is supplied.
    # Production deployments should set ZT_AUDIT_HMAC_KEY to keep the chain stable
    # across broker-token rotation and to let an external verifier use the same key.
    key_file = _key_path(path)
    if key_file.is_file():
        key = key_file.read_bytes()
        if len(key) == 32:
            return key
        raise RuntimeError(f"invalid audit key file: {key_file}")

    if not create:
        token_file = Path(".sentinel/broker.token")
        if token_file.is_file():
            token = token_file.read_text(encoding="utf-8").strip()
            if token:
                return _derive_key(token)
        raise RuntimeError("audit HMAC key unavailable; preserve the .key sidecar or set ZT_AUDIT_HMAC_KEY")

    key = secrets.token_bytes(32)
    key_file.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(key)
        stream.flush()
        os.fsync(stream.fileno())
    return key

def _read_last_record(path: Path) -> dict[str, Any] | None:
    if not path.exists() or path.stat().st_size == 0:
        return None
    with path.open("rb") as stream:
        position = stream.seek(0, os.SEEK_END)
        buffer = b""
        while position > 0:
            size = min(4096, position)
            position -= size
            stream.seek(position)
            buffer = stream.read(size) + buffer
            lines = buffer.splitlines()
            if len(lines) > 1 or position == 0:
                if not lines or not lines[-1].strip():
                    raise RuntimeError("audit log ends with a blank record")
                try:
                    return json.loads(lines[-1].decode("utf-8"))
                except Exception as exc:
                    raise RuntimeError("audit log has a malformed final record") from exc
    return None


def _head_mac(seq: int, digest: str, key: bytes) -> str:
    return hmac.new(key, _canonical({"seq": seq, "hash": digest}), hashlib.sha256).hexdigest()


def _write_head(path: Path, seq: int, digest: str, key: bytes) -> None:
    head = {"seq": seq, "hash": digest, "mac": _head_mac(seq, digest, key)}
    target = _head_path(path)
    temporary = target.with_name(target.name + ".tmp")
    with temporary.open("w", encoding="utf-8") as stream:
        json.dump(head, stream, sort_keys=True)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, target)
    try:
        directory_fd = os.open(target.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except OSError:
        pass


def _validate_head(path: Path, last: dict[str, Any] | None, key: bytes) -> tuple[bool, str]:
    head_path = _head_path(path)
    if last is None:
        if head_path.exists():
            try:
                head = json.loads(head_path.read_text(encoding="utf-8"))
                if int(head.get("seq", -1)) != -1 or head.get("hash") != ZERO:
                    return False, "audit head exists but log is empty (possible truncation)"
            except Exception:
                return False, "malformed audit head"
        return True, "empty"
    if not head_path.is_file():
        return False, "missing anchored audit head sidecar"
    try:
        head = json.loads(head_path.read_text(encoding="utf-8"))
        seq, digest = int(head["seq"]), str(head["hash"])
        if not hmac.compare_digest(str(head["mac"]), _head_mac(seq, digest, key)):
            return False, "audit head signature mismatch"
        if seq != int(last["seq"]) or not hmac.compare_digest(digest, str(last["hash"])):
            return False, "audit log head does not match anchored head (possible truncation or rollback)"
        return True, "OK"
    except Exception as exc:
        return False, f"invalid audit head: {exc}"


class AuditLog:
    """Append-only JSONL audit with HMAC chain, sequence numbers and an anchored head sidecar."""

    def __init__(self, path: str | None = None):
        self.path = Path(path or os.getenv("ZT_AUDIT_FILE", "data/audit.jsonl"))
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def append(self, event: dict[str, Any]) -> dict[str, Any]:
        with _AUDIT_LOCK:
            key = _load_key(self.path, create=True)
            with self.path.open("a+b") as stream:
                if fcntl is not None:
                    fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
                try:
                    previous = _read_last_record(self.path)
                    if previous is None:
                        seq, previous_hash = 0, ZERO
                        if _head_path(self.path).exists():
                            ok, message = _validate_head(self.path, None, key)
                            if not ok:
                                raise RuntimeError(message)
                    else:
                        if not _head_path(self.path).exists():
                            raise RuntimeError("refusing to append: existing audit log has no anchored head")
                        ok, message = _validate_head(self.path, previous, key)
                        if not ok:
                            raise RuntimeError(message)
                        seq = int(previous["seq"]) + 1
                        previous_hash = str(previous["hash"])

                    raw = dict(event)
                    decision_value = raw.get("decision", "MONITOR")
                    details = decision_value if isinstance(decision_value, dict) else {}
                    if details:
                        decision_value = details.get("outcome", "MONITOR")
                    decision_value = {
                        "ALLOW WITH MONITORING": "MONITOR",
                        "STEP-UP VALIDATION": "STEP_UP",
                    }.get(str(decision_value), str(decision_value))

                    record: dict[str, Any] = {
                        "seq": seq,
                        "ts": datetime.now(timezone.utc).isoformat(),
                        "run_id": str(raw.pop("run_id", "")),
                        "agent": str(raw.pop("agent", "system")),
                        "tool": str(raw.pop("tool", raw.get("type", "system_event"))),
                        "decision": str(decision_value),
                        "reason": str(raw.pop("reason", details.get("explanation", raw.get("type", "system event")))),
                        "prev_hash": previous_hash,
                    }
                    raw.pop("type", None)
                    raw.pop("decision", None)
                    for key_name, value in raw.items():
                        record[key_name] = value
                    record["hash"] = hmac.new(key, _canonical(record), hashlib.sha256).hexdigest()
                    line = json.dumps(record, sort_keys=True, ensure_ascii=False, default=str) + "\n"
                    stream.write(line.encode("utf-8"))
                    stream.flush()
                    os.fsync(stream.fileno())
                    _write_head(self.path, seq, record["hash"], key)
                    return record
                finally:
                    if fcntl is not None:
                        fcntl.flock(stream.fileno(), fcntl.LOCK_UN)


def verify(path: str) -> tuple[bool, str]:
    target = Path(path)
    if not target.exists():
        return False, f"missing audit file: {path}"
    try:
        key = _load_key(target, create=False)
        previous_hash = ZERO
        records = []
        for line_number, line in enumerate(target.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                return False, f"blank record at line {line_number}"
            try:
                record = json.loads(line)
            except Exception as exc:
                return False, f"invalid JSON at line {line_number}: {exc}"
            missing = [field for field in REQUIRED_FIELDS if field not in record]
            if missing:
                return False, f"record {line_number} missing required fields: {', '.join(missing)}"
            if record["decision"] not in DECISIONS:
                return False, f"invalid decision at line {line_number}: {record['decision']!r}"
            if record["seq"] != line_number - 1:
                return False, f"sequence mismatch at line {line_number}: expected {line_number - 1}"
            if record.get("prev_hash") != previous_hash:
                return False, f"chain break at line {line_number} (record deleted, reordered or predecessor changed)"
            claimed = record.get("hash")
            if not isinstance(claimed, str) or len(claimed) != 64:
                return False, f"missing or malformed HMAC at line {line_number}"
            unsigned = dict(record)
            unsigned.pop("hash", None)
            actual = hmac.new(key, _canonical(unsigned), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(actual, claimed):
                return False, f"HMAC mismatch at line {line_number} (record modified or forged)"
            previous_hash = claimed
            records.append(record)

        last = records[-1] if records else None
        ok, message = _validate_head(target, last, key)
        if not ok:
            return False, message
        return True, f"OK: {len(records)} records verified; head={previous_hash}; HMAC chain and anchor valid"
    except Exception as exc:
        return False, f"invalid audit log: {exc}"


def main():
    parser = argparse.ArgumentParser(description="Verify AegisGate HMAC-chained JSONL audit log")
    parser.add_argument("path", nargs="?", default=os.getenv("ZT_AUDIT_FILE", "data/audit.jsonl"))
    args = parser.parse_args()
    ok, message = verify(args.path)
    print(message)
    raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    main()
