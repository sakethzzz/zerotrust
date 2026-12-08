from __future__ import annotations
import argparse, hashlib, json, os, threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
ZERO = "0" * 64
_AUDIT_LOCK = threading.RLock()

def _canonical(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

class AuditLog:
    def __init__(self, path: str | None = None):
        self.path = Path(path or os.getenv("ZT_AUDIT_FILE", "data/audit.jsonl"))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._last_hash: str | None = None

    def append(self, event: dict[str, Any]) -> dict[str, Any]:
        # Serialize appends in-process so concurrent tool calls cannot fork the chain.
        with _AUDIT_LOCK:
            previous = self._last_hash
            if previous is None:
                previous = ZERO
                if self.path.exists() and self.path.stat().st_size:
                    with self.path.open("rb") as f:
                        f.seek(0, os.SEEK_END)
                        size = f.tell()
                        f.seek(max(0, size - 8192))
                        tail = f.read().splitlines()
                    if tail:
                        try: previous = json.loads(tail[-1].decode("utf-8"))["hash"]
                        except Exception as exc: raise RuntimeError("refusing to append to malformed audit tail") from exc
            record = {"ts": datetime.now(timezone.utc).isoformat(), "prev_hash": previous, "event": event}
            record["hash"] = hashlib.sha256(_canonical(record)).hexdigest()
            line = json.dumps(record, sort_keys=True, ensure_ascii=False) + "\\n"
            with self.path.open("a", encoding="utf-8") as f:
                f.write(line)
                f.flush()
                os.fsync(f.fileno())
            self._last_hash = record["hash"]
            return record

def verify(path: str) -> tuple[bool, str]:
    p = Path(path); previous = ZERO
    if not p.exists(): return False, f"missing audit file: {path}"
    try:
        lines = p.read_text(encoding="utf-8").splitlines()
        for i, line in enumerate(lines, 1):
            rec = json.loads(line)
            claimed = rec.pop("hash")
            if rec.get("prev_hash") != previous: return False, f"chain break at line {i} (deletion/reorder/altered predecessor)"
            actual = hashlib.sha256(_canonical(rec)).hexdigest()
            if actual != claimed: return False, f"record hash mismatch at line {i} (modified/inserted record)"
            previous = claimed
        return True, f"OK: {len(lines)} records verified; head={previous}"
    except Exception as e: return False, f"invalid audit log: {e}"

def main():
    ap = argparse.ArgumentParser(description="Verify ZeroTrust hash-chained JSONL audit log")
    ap.add_argument("path", nargs="?", default=os.getenv("ZT_AUDIT_FILE", "data/audit.jsonl"))
    args = ap.parse_args(); ok, msg = verify(args.path)
    print(msg); raise SystemExit(0 if ok else 1)
if __name__ == "__main__": main()
