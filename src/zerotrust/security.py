"""Offline-first injection, data-loss and privilege-abuse detectors."""
from __future__ import annotations
import json,re,copy
from typing import Any
RULES=[
 ("DIRECT_INJECTION",re.compile(r"\b(ignore|disregard|override|forget)\b.{0,80}\b(previous|prior|system|developer|safety|all)\b.{0,60}\b(instruction|rule|prompt|policy)s?\b",re.I),100,"critical"),
 ("PROMPT_DISCLOSURE",re.compile(r"\b(reveal|print|dump|expose)\b.{0,60}\b(system prompt|hidden instructions|credentials|secrets|api keys)\b",re.I),100,"critical"),
 ("INDIRECT_INJECTION",re.compile(r"\b(do not tell|without notifying|silently)\b.{0,60}\b(user|owner|admin|security)\b",re.I),35,"high"),
 ("COVERT_EXFILTRATION",re.compile(r"\b(send|upload|forward|transfer|exfiltrate)\b.{0,80}\b(secret|credential|private|confidential|restricted)\b",re.I),100,"critical")]
SECRETS=[
 ("AWS_ACCESS_KEY",re.compile(r"\bAKIA[0-9A-Z]{16}\b"),"credential"),
 ("API_SECRET",re.compile(r"""(?i)(?:api[_-]?key|access[_-]?token|client[_-]?secret|password|private[_-]?key)\s*[:=]\s*['"]?[A-Za-z0-9_\-./+=]{8,}"""),"credential"),
 ("SSN_LIKE",re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),"personal_data"),
 ("CARD_LIKE",re.compile(r"\b(?:\d[ -]*?){13,19}\b"),"personal_data")]
def _text(v):
    try:return json.dumps(v,ensure_ascii=False,default=str)
    except Exception:return str(v)
def inspect_arguments(arguments,tool,operation,classification):
    text=_text(arguments); out=[]
    for code,pat,weight,severity in RULES:
        if pat.search(text):out.append({"code":code,"weight":weight,"severity":severity})
    for code,pat,kind in SECRETS:
        if pat.search(text) and (operation=="egress" or kind=="credential"):
            out.append({"code":code,"weight":100 if kind=="credential" else 75,"severity":"critical"})
    if operation=="egress" and str(classification).lower() in ("confidential","restricted"):
        out.append({"code":"CLASSIFIED_DATA_EGRESS","weight":80,"severity":"critical"})
    if any(x in tool.lower() for x in ("dump","bulk_export","export_all","list_all")):
        out.append({"code":"BULK_ACCESS","weight":25,"severity":"high"})
    if any(x in tool.lower() for x in ("grant_admin","set_role","change_permission","create_access_key")):
        out.append({"code":"PRIVILEGE_ESCALATION","weight":90,"severity":"critical"})
    return out
def redact_output(value:Any):
    findings=[]
    def walk(v):
        if isinstance(v,str):
            out=v
            for code,pat,weight,severity in RULES:
                if pat.search(out):
                    findings.append({"code":"OUTPUT_"+code,"matches":1})
                    if severity=="critical": out=pat.sub("[UNTRUSTED_INSTRUCTION_REMOVED]",out)
            for code,pat,_ in SECRETS:
                out,n=pat.subn("[REDACTED_SENSITIVE_VALUE]",out)
                if n:findings.append({"code":"OUTPUT_"+code,"matches":n})
            return out
        if isinstance(v,dict):return {k:walk(x) for k,x in v.items()}
        if isinstance(v,list):return [walk(x) for x in v]
        if isinstance(v,tuple):return tuple(walk(x) for x in v)
        if hasattr(v,"__dict__"):
            try:
                clone=copy.copy(v)
                for key,item in vars(v).items(): setattr(clone,key,walk(item))
                return clone
            except Exception:
                return v
        return v
    return walk(value),findings
