from __future__ import annotations

"""MCP stdio security gateway.

Run this as the MCP server command in an agent's MCP configuration. It starts the
real upstream MCP server, inspects every tools/call request, and forwards only
permitted calls. MCP stdio uses one JSON-RPC message per line.
"""
import argparse
import json
import os
import shlex
import subprocess
import sys
from typing import Any

from .audit import AuditLog
from .engine import PolicyStore, decide

ERROR_CODE = -32003


def _write(message: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(message, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def _error(request_id: Any, decision: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {
        "code": ERROR_CODE, "message": "ZeroTrust blocked this MCP tool call",
        "data": decision,
    }}


def inspect_tool_call(message: dict[str, Any], agent: str, token: str | None,
                      policy: PolicyStore, audit: AuditLog) -> dict[str, Any] | None:
    """Return a JSON-RPC denial response, or None when the message may pass."""
    if message.get("method") != "tools/call":
        return None
    params = message.get("params") or {}
    tool = str(params.get("name", ""))
    arguments = params.get("arguments") or {}
    decision = decide(agent, token, tool, arguments, policy)
    payload = decision.__dict__
    audit.append({"type": "mcp_stdio_tool_call", "decision": payload})
    if decision.outcome in {"BLOCK", "STEP-UP VALIDATION"}:
        return _error(message.get("id"), payload)
    return None


def run(command: list[str]) -> int:
    agent = os.getenv("ZT_AGENT_ID", "")
    token = os.getenv("ZT_AGENT_TOKEN")
    if not agent:
        print("ZeroTrust: set ZT_AGENT_ID before starting the MCP proxy", file=sys.stderr)
        return 2
    if not command:
        raw = os.getenv("ZT_UPSTREAM_COMMAND", "")
        command = shlex.split(raw) if raw else []
    if not command:
        print("ZeroTrust: provide an upstream command after -- or set ZT_UPSTREAM_COMMAND", file=sys.stderr)
        return 2

    policy = PolicyStore()
    audit = AuditLog()
    try:
        upstream = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=sys.stderr, text=True, bufsize=1)
    except OSError as exc:
        print(f"ZeroTrust: could not start upstream MCP server: {exc}", file=sys.stderr)
        return 3

    assert upstream.stdin is not None and upstream.stdout is not None
    try:
        for raw_line in sys.stdin:
            if not raw_line.strip():
                continue
            try:
                message = json.loads(raw_line)
            except json.JSONDecodeError:
                print("ZeroTrust: malformed JSON-RPC input", file=sys.stderr)
                continue
            if isinstance(message, dict):
                denied = inspect_tool_call(message, agent, token, policy, audit)
                if denied is not None:
                    _write(denied)
                    continue
            upstream.stdin.write(raw_line if raw_line.endswith("\n") else raw_line + "\n")
            upstream.stdin.flush()
            request_id = message.get("id") if isinstance(message, dict) else None
            if request_id is None:
                continue
            while True:
                response_line = upstream.stdout.readline()
                if not response_line:
                    return upstream.poll() or 0
                try:
                    response = json.loads(response_line)
                except json.JSONDecodeError:
                    print("ZeroTrust: malformed upstream JSON-RPC response", file=sys.stderr)
                    continue
                _write(response)
                if isinstance(response, dict) and response.get("id") == request_id:
                    break
        return 0
    finally:
        if upstream.poll() is None:
            upstream.terminate()
            try:
                upstream.wait(timeout=2)
            except subprocess.TimeoutExpired:
                upstream.kill()
                upstream.wait()


def main() -> None:
    parser = argparse.ArgumentParser(description="ZeroTrust MCP stdio gateway")
    parser.add_argument("command", nargs=argparse.REMAINDER,
                        help="upstream MCP server command; separate with --")
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    raise SystemExit(run(command))


if __name__ == "__main__":
    main()
