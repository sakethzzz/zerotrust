from __future__ import annotations
import argparse, hashlib, json, os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
ZERO = "0" * 64

def _canonical(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

class AuditLog:
    def __init__(self, path: str | None = None):
        self.path = Path(path or os.getenv("ZT_AUDIT_FILE", "data/audit.jsonl"))
        self.path.parent.mkdir(parents=True, exist_ok=True)
    def append(self, event: dict[str, Any]) -> dict[str, Any]:
        previous = ZERO
        if self.path.exists() and self.path.stat().st_size:
            for line in self.path.read_text().splitlines():
                previous = json.loads(line)["hash"]
        record = {"ts": datetime.now(timezone.utc).isoformat(), "prev_hash": previous, "event": event}
        record["hash"] = hashlib.sha256(_canonical(record)).hexdigest()
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n")
            f.flush(); os.fsync(f.fileno())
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
