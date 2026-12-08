from __future__ import annotations
import json
import os
from typing import Any
from fastapi import FastAPI, Header, HTTPException
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from .engine import PolicyStore, decide
from .audit import AuditLog, verify

app = FastAPI(title="ZeroTrust Agent Security Broker", version="0.1.0")
policy = PolicyStore()
audit = AuditLog()

class AuthorizeRequest(BaseModel):
    agent: str
    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)

@app.get("/health")
def health():
    return {"status": "ok", "service": "zerotrust-broker", "policy_agents": len(policy._data.get("agents", {}))}

@app.post("/v1/authorize")
def authorize(req: AuthorizeRequest, x_agent_token: str | None = Header(default=None)):
    d = decide(req.agent, x_agent_token, req.tool, req.arguments, policy)
    audit.append({"type": "authorization_decision", "decision": d.__dict__})
    return d.__dict__

@app.post("/v1/tools/call")
def guarded_call(req: AuthorizeRequest, x_agent_token: str | None = Header(default=None)):
    d = decide(req.agent, x_agent_token, req.tool, req.arguments, policy)
    audit.append({"type": "tool_call_gate", "decision": d.__dict__})
    if d.outcome == "BLOCK":
        raise HTTPException(403, detail=d.__dict__)
    if d.outcome == "STEP-UP VALIDATION":
        raise HTTPException(428, detail=d.__dict__)
    return {"executed": False, "message": "Authorized by policy; connect the Sentinel MCP upstream adapter to execute tools.", "decision": d.__dict__}

@app.post("/v1/policy/reload")
def reload_policy(x_admin_token: str | None = Header(default=None)):
    expected = os.getenv("ZT_ADMIN_TOKEN", "")
    if not expected or x_admin_token != expected:
        raise HTTPException(401, "admin token required")
    changed = policy.reload(force=True)
    audit.append({"type": "policy_reload", "changed": changed})
    return {"reloaded": changed}

@app.get("/v1/audit/recent")
def recent_audit(limit: int = 100):
    if not audit.path.exists():
        return {"events": []}
    rows = audit.path.read_text(encoding="utf-8").splitlines()[-max(1, min(limit, 500)):]
    return {"events": [json.loads(x) for x in reversed(rows)]}

@app.get("/v1/audit/verify")
def verify_audit():
    ok, message = verify(str(audit.path))
    return {"valid": ok, "message": message}

app.mount("/", StaticFiles(directory="dashboard", html=True), name="dashboard")
