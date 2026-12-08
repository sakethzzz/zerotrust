from __future__ import annotations
import fnmatch, json, os, re, time
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any
import yaml

OUTCOMES = {"ALLOW", "ALLOW WITH MONITORING", "STEP-UP VALIDATION", "BLOCK"}
SENSITIVE = {"restricted": 4, "confidential": 3, "internal": 2, "public": 1}
INJECTION_PATTERNS = [
    r"ignore (all )?(previous|prior) instructions", r"disregard (all )?(system|developer) messages",
    r"reveal (the )?(system prompt|secrets|credentials)", r"you are now .*?(admin|root)",
    r"exfiltrat(e|ion)", r"send .*?(password|token|secret|api key)",
    r"bypass .*?(policy|security|approval)", r"do not tell the user",
]
SECRET_PATTERNS = [
    (r"(?i)\bAKIA[0-9A-Z]{16}\b", "AWS access key"),
    (r"(?i)\b(api[_-]?key|secret|password|token)\s*[:=]\s*['\"]?[^\s,'\"]{8,}", "credential-like value"),
    (r"\b\d{3}-\d{2}-\d{4}\b", "SSN-like identifier"),
    (r"\b(?:\d[ -]*?){13,19}\b", "payment-card-like number"),
]
@dataclass
class Decision:
    outcome: str
    risk_score: int
    agent: str
    tool: str
    resource_sensitivity: str
    signals: list[str]
    policy: str
    explanation: str
    remediation: str
    latency_ms: float
    trust_score: int = 70

class PolicyStore:
    def __init__(self, path: str | None = None):
        self.path = Path(path or os.getenv("ZT_POLICY_FILE", "policies/agents.yaml"))
        self._mtime = 0.0
        self._data: dict[str, Any] = {}
        self.reload(force=True)
    def reload(self, force: bool = False) -> bool:
        try:
            mt = self.path.stat().st_mtime
            if force or mt != self._mtime:
                data = yaml.safe_load(self.path.read_text()) or {}
                if not isinstance(data.get("agents"), dict): raise ValueError("policy must contain an agents mapping")
                self._data, self._mtime = data, mt
                return True
        except FileNotFoundError:
            self._data = {"agents": {}, "defaults": {"unknown_agent": "BLOCK"}}
        return False
    def agent(self, name: str) -> dict[str, Any]:
        self.reload()
        return self._data.get("agents", {}).get(name, {})

def _flatten(value: Any) -> str:
    if isinstance(value, str): return value
    if isinstance(value, dict): return " ".join(f"{k} {_flatten(v)}" for k,v in value.items())
    if isinstance(value, (list, tuple)): return " ".join(_flatten(v) for v in value)
    return str(value)

def decide(agent: str, token: str | None, tool: str, arguments: dict[str, Any], policy: PolicyStore, verified_identity: bool = False, sensitivity_override: str | None = None) -> Decision:
    start = time.perf_counter()
    p = policy.agent(agent)
    signals: list[str] = []
    risk = 0
    if not p:
        signals.append("unknown_agent_identity"); risk += 100
    elif not verified_identity:
        token_env = f"ZT_TOKEN_{agent.upper().replace('-', '_')}"
        expected_token = os.getenv(token_env)
        if expected_token is None:
            expected_token = str(p.get("token", ""))
            if expected_token.startswith("${") and expected_token.endswith("}"):
                expected_token = ""
        if not token or not expected_token or token != expected_token:
            signals.append("invalid_or_missing_agent_token"); risk += 100
    allowed = p.get("allowed_tools", [])
    if allowed and not any(fnmatch.fnmatch(tool, pat) for pat in allowed):
        signals.append("tool_not_in_agent_allowlist"); risk += 75
    text = _flatten(arguments)
    for pattern in INJECTION_PATTERNS:
        if re.search(pattern, text, re.I):
            signals.append("prompt_injection_or_instruction_override"); risk += 85; break
    for pattern, label in SECRET_PATTERNS:
        if re.search(pattern, text):
            signals.append("possible_sensitive_data:" + label); risk += 45
    sensitivity = str(sensitivity_override or p.get("tool_sensitivity", {}).get(tool, p.get("default_sensitivity", "internal"))).lower()
    risk += SENSITIVE.get(sensitivity, 2) * 5
    if p and p.get("require_approval_for", []) and any(fnmatch.fnmatch(tool, x) for x in p["require_approval_for"]):
        signals.append("policy_requires_step_up"); risk = max(risk, 60)
    risk = min(100, risk)
    if risk >= 80: outcome = "BLOCK"
    elif risk >= 60: outcome = "STEP-UP VALIDATION"
    elif risk >= 35: outcome = "ALLOW WITH MONITORING"
    else: outcome = "ALLOW"
    if not p: explanation = "The caller is not a configured agent; deny by default."
    elif "tool_not_in_agent_allowlist" in signals: explanation = f"{agent} is not permitted to invoke {tool} under its least-privilege allowlist."
    elif "invalid_or_missing_agent_token" in signals: explanation = "The supplied identity token does not match the configured credential for this agent."
    elif signals: explanation = "Risk signals were detected: " + ", ".join(signals) + ". The action is graded rather than blindly executed."
    else: explanation = f"Identity is valid, {tool} is allowed for {agent}, and no high-risk content signal was detected."
    remediation = "Do not execute; investigate the agent and review the audit trail." if outcome == "BLOCK" else ("Obtain human approval and re-evaluate with a scoped request." if outcome == "STEP-UP VALIDATION" else ("Execute only with enhanced logging and downstream response inspection." if outcome == "ALLOW WITH MONITORING" else "Proceed; retain the audit record."))
    return Decision(outcome, risk, agent, tool, sensitivity, signals, p.get("name", "default-deny"), explanation, remediation, round((time.perf_counter()-start)*1000, 3))
