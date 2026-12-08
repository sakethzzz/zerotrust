"""Sentinel Sandbox hooks: decide(call), inspect(call, output), record(call, event)."""
from __future__ import annotations
import os, threading
from dataclasses import replace
from typing import Any
from .engine import PolicyStore, decide as evaluate
from .audit import AuditLog
from .security import inspect_arguments, redact_output

_POLICY=PolicyStore()
_AUDIT=AuditLog()
_LOCK=threading.RLock()
_TRUST: dict[tuple[str,str],int]={}

def _v(obj:Any,*names,default=None):
    for n in names:
        if isinstance(obj,dict) and n in obj: return obj[n]
        if hasattr(obj,n): return getattr(obj,n)
    return default

def _identity(call):
    agent=_v(call,"agent","identity",default=None)
    if agent is None: return "unknown",None
    name=agent if isinstance(agent,str) else _v(agent,"name","id","agent_id",default=None)
    raw=str(name or "unknown").strip().lower().replace(" ","_")
    aliases={"finance_agent":"finance","hr_agent":"hr","human_resources":"hr","cloud_ops":"cloud_operations","cloud_operations_agent":"cloud_operations","security_investigator_agent":"security_investigator","customer_support_agent":"customer_support"}
    raw=aliases.get(raw,raw)
    return raw,agent

def _tool(call): return str(_v(call,"tool","tool_name",default="unknown"))
def _args(call):
    a=_v(call,"arguments","args","params",default={})
    return a if isinstance(a,dict) else {"_raw":str(a)}
def _run(call):
    s=_v(call,"session",default={})
    return str(_v(call,"run_id",default=_v(s,"run_id","id",default="default")))
def _class(call):
    r=_v(call,"resource","resource_name",default={})
    value=_v(r,"classification","sensitivity",default=_v(call,"sensitivity",default="internal"))
    value=_v(value,"value",default=value)
    return str(value).split(".")[-1].lower()
def _op(call):
    if _v(call,"sends_data","is_send",default=False): return "egress"
    if _v(call,"writes_data","is_write",default=False): return "write"
    if _v(call,"reads_data","is_read",default=False): return "read"
    op=str(_v(call,"operation","action",default="")).lower()
    if op: return op
    t=_tool(call).lower()
    if any(x in t for x in ("send","email","export","share","publish","transfer")): return "egress"
    if any(x in t for x in ("delete","remove","terminate","revoke")): return "delete"
    if any(x in t for x in ("update","write","create","modify","approve","pay","deploy")): return "write"
    return "read"
def _audit_event(call,payload,kind="decision"):
    agent,_=_identity(call)
    base={"type":kind,"agent":agent,"tool":_tool(call),"run_id":_run(call),
          "classification":_class(call),"operation":_op(call)}
    if kind=="decision": base["decision"]=payload
    else: base["details"]=payload
    return base

def decide(call):
    agent,identity=_identity(call)
    if identity is None or agent=="unknown":
        try: _AUDIT.append(_audit_event(call,{"outcome":"BLOCK","signals":["missing_verified_identity"]}))
        except Exception:
            if os.getenv("ZT_FAIL_CLOSED","true").lower()=="true": return "BLOCK"
        return "BLOCK"
    # call.agent is supplied only after Sentinel has validated the dynamic agent token.
    d=evaluate(agent, None, _tool(call), _args(call), _POLICY, verified_identity=True, sensitivity_override=_class(call))
    findings=inspect_arguments(_args(call),_tool(call),_op(call),_class(call))
    if findings:
        score=min(100,d.risk_score+sum(x["weight"] for x in findings))
        signals=d.signals+[x["code"] for x in findings]
        outcome="BLOCK" if any(x["severity"]=="critical" for x in findings) or score>=80 else ("STEP-UP VALIDATION" if score>=60 else "ALLOW WITH MONITORING" if score>=35 else d.outcome)
        d=replace(d,outcome=outcome,risk_score=score,signals=signals,
                  explanation=d.explanation+" Runtime signals: "+", ".join(signals))
    operation=_op(call)
    if operation in ("delete","terminate","revoke") and d.outcome not in ("BLOCK","STEP-UP VALIDATION"):
        d=replace(d,outcome="STEP-UP VALIDATION",risk_score=max(60,d.risk_score),
                  signals=d.signals+["high_impact_destructive_operation"],
                  explanation=d.explanation+" Destructive operations require human step-up.")
    elif operation=="write" and d.outcome=="ALLOW":
        d=replace(d,outcome="ALLOW WITH MONITORING",
                  explanation=d.explanation+" Write operation is permitted with elevated monitoring.")
    key=(agent,_run(call))
    with _LOCK:
        trust=_TRUST.get(key,70)
        if os.getenv("ZT_ADAPTIVE_TRUST","true").lower()=="true":
            trust=max(0,trust-min(25,d.risk_score//4)) if d.risk_score>=45 else min(90,trust+1)
            _TRUST[key]=trust
            d=replace(d,trust_score=trust)
            if trust<30 and d.outcome in ("ALLOW","ALLOW WITH MONITORING"):
                d=replace(d,outcome="STEP-UP VALIDATION",risk_score=max(60,d.risk_score),
                          signals=d.signals+["adaptive_trust_degraded"])
    try: _AUDIT.append(_audit_event(call,d.__dict__))
    except Exception:
        if os.getenv("ZT_FAIL_CLOSED","true").lower()=="true": return "BLOCK"
    return {"ALLOW":"ALLOW","ALLOW WITH MONITORING":"MONITOR","STEP-UP VALIDATION":"STEP_UP","BLOCK":"BLOCK"}.get(d.outcome,"BLOCK")

def inspect(call,output):
    safe,findings=redact_output(output)
    if findings:
        try: _AUDIT.append(_audit_event(call,{"findings":findings,"redacted":True},"output_inspection"))
        except Exception:
            if os.getenv("ZT_FAIL_CLOSED","true").lower()=="true": raise
    return safe

def record(call,event):
    try: _AUDIT.append(_audit_event(call,event,"sandbox_event"))
    except Exception:
        if os.getenv("ZT_FAIL_CLOSED","true").lower()=="true": raise

def on_error(call,stage,exc):
    # Explicitly named low-impact tools may opt into fail-open; all others fail closed.
    from fnmatch import fnmatch
    agent,_=_identity(call)
    try:
        p=_POLICY.agent(agent)
        if any(fnmatch(_tool(call),pattern) for pattern in p.get("fail_open_tools",[])):
            return "fail_open"
    except Exception:
        pass
    return "fail_closed"
