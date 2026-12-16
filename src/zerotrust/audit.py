from __future__ import annotations

import argparse
import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ZERO = "0" * 64
_AUDIT_LOCK = threading.RLock()


def _canonical(obj: dict[str, Any]) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()


def _tail_hash(path: Path) -> str:
    """Read the last complete record hash without trusting an instance cache."""
    if not path.exists() or path.stat().st_size == 0:
        return ZERO

    with path.open("rb") as stream:
        position = stream.seek(0, os.SEEK_END)
        buffer = b""
        while position > 0:
            size = min(4096, position)
            position -= size
            stream.seek(position)
            buffer = stream.read(size) + buffer
            lines = buffer.splitlines()
            complete = [line for line in lines if line.strip()]
            # If we have reached the beginning, the first line is complete too.
            if len(lines) > 1 or position == 0:
                if not complete:
                    return ZERO
                try:
                    record = json.loads(complete[-1].decode("utf-8"))
                    claimed = record.get("hash")
                    predecessor = record.get("prev_hash")
                    if not isinstance(claimed, str) or len(claimed) != 64:
                        raise ValueError("missing or malformed hash")
                    if not isinstance(predecessor, str) or len(predecessor) != 64:
                        raise ValueError("missing or malformed predecessor hash")
                    return claimed
                except Exception as exc:
                    raise RuntimeError("refusing to append to malformed audit tail") from exc

    return ZERO


class AuditLog:
    def __init__(self, path: str | None = None):
        self.path = Path(path or os.getenv("ZT_AUDIT_FILE", "data/audit.jsonl"))
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def append(self, event: dict[str, Any]) -> dict[str, Any]:
        # Re-read the tail under the shared lock. A per-instance cached hash can
        # fork the chain when two AuditLog objects append to the same file.
        with _AUDIT_LOCK:
            previous = _tail_hash(self.path)
            record = {
                "ts": datetime.now(timezone.utc).isoformat(),
                "prev_hash": previous,
                "event": event,
            }
            record["hash"] = hashlib.sha256(_canonical(record)).hexdigest()
            line = json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n"
            with self.path.open("a", encoding="utf-8") as stream:
                stream.write(line)
                stream.flush()
                os.fsync(stream.fileno())
            return record


def verify(path: str) -> tuple[bool, str]:
    target = Path(path)
    previous = ZERO
    if not target.exists():
        return False, f"missing audit file: {path}"
    try:
        lines = target.read_text(encoding="utf-8").splitlines()
        for index, line in enumerate(lines, 1):
            record = json.loads(line)
            claimed = record.pop("hash")
            if record.get("prev_hash") != previous:
                return False, (
                    f"chain break at line {index} "
                    "(deletion/reorder/altered predecessor)"
                )
            actual = hashlib.sha256(_canonical(record)).hexdigest()
            if actual != claimed:
                return False, (
                    f"record hash mismatch at line {index} "
                    "(modified/inserted record)"
                )
            previous = claimed
        return True, f"OK: {len(lines)} records verified; head={previous}"
    except Exception as exc:
        return False, f"invalid audit log: {exc}"


def main():
    parser = argparse.ArgumentParser(
        description="Verify AegisGate hash-chained JSONL audit log"
    )
    parser.add_argument(
        "path", nargs="?", default=os.getenv("ZT_AUDIT_FILE", "data/audit.jsonl")
    )
    args = parser.parse_args()
    ok, message = verify(args.path)
    print(message)
    raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    main()
