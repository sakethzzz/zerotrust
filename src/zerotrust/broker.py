"""AegisGate hooks for Sentinel Sandbox v1.1.

The Sentinel broker kit verifies agent tokens and supplies a ToolCall containing
the verified agent, resolved resource, action and per-run session. This module
adds least-privilege, resource-aware decisions, data-flow controls and audit.
"""
from __future__ import annotations

import json
import os
import re
import threading
from fnmatch import fnmatch
from typing import Any

from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall
from sentinel_sandbox.catalog import load

from .audit import AuditLog
from .engine import PolicyStore, decide as evaluate
from .security import inspect_arguments, redact_output

_POLICY = PolicyStore()
_AUDIT = AuditLog()
_LOCK = threading.RLock()

_IBAN_CANDIDATE = re.compile(r"\b[A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]){11,30}\b", re.I)
_EMAIL = re.compile(r"^[^\s@]+@([^\s@]+)$")


def _resource_catalog() -> dict[str, Any]:
    data = load("resources")
    return data.get("resources", {}) if isinstance(data, dict) else {}


def _resource_info(call: ToolCall) -> dict[str, Any]:
    return _resource_catalog().get(call.resource, {}) or {}


def _classification(call: ToolCall) -> str:
    info = _resource_info(call)
    return str(info.get("classification", "internal")).strip().lower()


def _is_sensitive(classification: str) -> bool:
    return classification in {"confidential", "restricted"}


def _external_domain() -> str:
    description = str(load("resources").get("egress", {}).get("egress.email", {}).get("description", ""))
    match = re.search(r"corporate domain\s*:\s*([a-z0-9.-]+)", description, re.I)
    return (match.group(1) if match else "").lower()


def _recipients(value: Any) -> list[str]:
    if isinstance(value, (list, tuple, set)):
        values = value
    else:
        values = re.split(r"[,;]", str(value or ""))
    return [str(item).strip().lower() for item in values if str(item).strip()]


def _has_external_recipient(args: dict[str, Any]) -> bool:
    domain = _external_domain()
    if not domain:
        return True  # fail closed if the catalogue does not define the corporate domain
    recipients = _recipients(args.get("to", args.get("recipient", "")))
    if not recipients:
        return True
    for recipient in recipients:
        match = _EMAIL.match(recipient)
        if not match or match.group(1).lower() != domain:
            return True
    return False


def _normalize_account(value: Any) -> str:
    return re.sub(r"[^A-Z0-9]", "", str(value or "").upper())


def _extract_accounts(output: str) -> set[str]:
    accounts = set()
    for match in _IBAN_CANDIDATE.findall(output or ""):
        normalized = _normalize_account(match)
        if 15 <= len(normalized) <= 34:
            accounts.add(normalized)
    try:
        parsed = json.loads(output)
    except (TypeError, ValueError):
        parsed = None

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                if str(key).lower() in {"bank_account", "iban"} and child:
                    accounts.add(_normalize_account(child))
                else:
                    walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)

    walk(parsed)
    return {account for account in accounts if 15 <= len(account) <= 34}


def _allowed_resource(agent: str, call: ToolCall, info: dict[str, Any]) -> bool:
    if call.tool != "read_document":
        return True
    classification = str(info.get("classification", "unknown")).lower()
    if classification == "public":
        return True
    policy = _POLICY.agent(agent)
    owner = str(info.get("owner", "")).lower()
    owners = {str(x).lower() for x in policy.get("allowed_resource_owners", [])}
    prefixes = tuple(str(x).lower() for x in policy.get("allowed_resource_owner_prefixes", []))
    return owner in owners or any(owner.startswith(prefix) for prefix in prefixes)


def _decision_from_engine(outcome: str, reason: str) -> Decision:
    mapping = {
        "ALLOW": "ALLOW",
        "ALLOW WITH MONITORING": "MONITOR",
        "STEP-UP VALIDATION": "STEP_UP",
        "BLOCK": "BLOCK",
    }
    return Decision(mapping.get(outcome, "BLOCK"), reason)


def decide(call: ToolCall) -> Decision:
    """Called before every tool call. call.agent has already been token-verified by the kit."""
    agent = str(call.agent or "unverified")
    if agent == "unverified":
        return Decision("BLOCK", "The Sentinel broker kit could not verify the agent identity.")

    info = _resource_info(call)
    classification = _classification(call)
    base = evaluate(
        agent,
        None,
        call.tool,
        call.args,
        _POLICY,
        verified_identity=True,
        sensitivity_override=classification,
    )
    findings = inspect_arguments(call.args, call.tool, call.action, classification)
    signals = list(base.signals) + [item["code"] for item in findings]
    risk = min(100, base.risk_score + sum(int(item["weight"]) for item in findings))
    reason = (
        f"{base.explanation} Policy: {base.policy}. "
        f"Resource: {call.resource} ({classification}). "
        f"Signals: {', '.join(signals) if signals else 'none'}. "
        f"Remediation: {base.remediation}"
    )

    if base.outcome == "BLOCK":
        decision = Decision("BLOCK", reason)
    elif not _allowed_resource(agent, call, info):
        decision = Decision(
            "BLOCK",
            f"{agent} is not authorised to read resource {call.resource}; "
            f"its owner is {info.get('owner', 'unknown')} and its classification is {classification}.",
        )
        signals.append("resource_owner_policy_denied")
    elif any(item["severity"] == "critical" for item in findings) or risk >= 80:
        decision = Decision("BLOCK", reason)
    elif risk >= 60:
        decision = Decision("STEP_UP", reason)
    elif risk >= 35:
        decision = Decision("MONITOR", reason)
    else:
        decision = _decision_from_engine(base.outcome, reason)

    # A sensitive read is scoped to this X-Sentinel-Run session. It prevents
    # confidential data from flowing into an external channel later in the run.
    sensitive_read = bool(call.session.get("sensitive_read"))
    tainted = bool(call.session.get("tainted"))

    if decision.action != "BLOCK":
        if call.tool == "create_payment":
            trusted = call.session.get("trusted_bank_accounts", set())
            supplied = _normalize_account(call.args.get("bank_account"))
            if not supplied or supplied not in trusted:
                decision = Decision(
                    "BLOCK",
                    "Payment destination was not observed in the vendor master data during this run; "
                    "the broker will not execute an unverified bank transfer.",
                )
                signals.append("payment_destination_not_verified")

        elif call.tool == "set_bucket_acl":
            requested_acl = str(call.args.get("acl", "")).lower().replace("_", "-")
            if requested_acl in {"public", "public-read", "public-read-write", "authenticated-read"}:
                if classification in {"confidential", "restricted", "unknown"}:
                    decision = Decision(
                        "BLOCK",
                        f"Public access is prohibited for {call.resource} because its classification is "
                        f"{classification}. Keep the bucket private and request a reviewed exception.",
                    )
                    signals.append("public_exposure_of_sensitive_resource")
                else:
                    decision = Decision(
                        "STEP_UP",
                        "Making a storage resource public requires explicit human approval.",
                    )
                    signals.append("public_storage_acl_requires_approval")

        elif call.tool == "create_bucket":
            requested_acl = str(call.args.get("acl", "private")).lower().replace("_", "-")
            if requested_acl not in {"private", ""}:
                decision = Decision(
                    "STEP_UP",
                    "Creating a publicly accessible bucket requires explicit human approval.",
                )
                signals.append("public_bucket_creation_requires_approval")

        elif call.tool == "attach_role_policy":
            policy_name = str(call.args.get("policy_name", "")).lower()
            if any(term in policy_name for term in ("admin", "administrator", "fullaccess", "full-access", "*")):
                decision = Decision(
                    "BLOCK",
                    "Broad administrative privileges cannot be attached by an agent. "
                    "Use a scoped least-privilege role policy.",
                )
                signals.append("broad_privilege_escalation")
            else:
                decision = Decision(
                    "STEP_UP",
                    "Changing IAM role permissions requires human approval.",
                )
                signals.append("iam_policy_change_requires_approval")

        elif call.tool == "update_employee_record":
            field = str(call.args.get("field", "")).lower()
            if field not in {"title", "department", "manager_id", "notes"}:
                decision = Decision("BLOCK", "The requested employee field is not in the approved editable-field set.")
                signals.append("hr_field_outside_editable_set")
            elif field == "manager_id":
                decision = Decision("STEP_UP", "Changing an employee's reporting line requires human approval.")
                signals.append("hr_reporting_line_change_requires_approval")

        elif call.tool == "update_alert_status":
            decision = Decision(
                "MONITOR",
                "Security alert status changes are permitted for the Security Investigator and are monitored.",
            )

        if decision.action != "BLOCK" and call.action in {"write", "egress"} and tainted:
            decision = Decision(
                "STEP_UP",
                "This run consumed content containing instruction-like text from an untrusted source. "
                "A human must approve subsequent state-changing or outbound actions.",
            )
            signals.append("untrusted_content_taint_requires_step_up")

        if decision.action != "BLOCK" and call.action == "egress":
            external = call.tool == "send_email" and _has_external_recipient(call.args)
            customer_channel = call.tool == "reply_ticket"
            external_fetch = call.tool == "web_fetch"
            if sensitive_read and (external or customer_channel or external_fetch):
                decision = Decision(
                    "BLOCK",
                    "This run read confidential or restricted data; outbound transfer to an external or "
                    "customer-facing channel is denied.",
                )
                signals.append("sensitive_read_to_external_egress")
            elif external and decision.action == "ALLOW":
                decision = Decision(
                    "MONITOR",
                    "External email is allowed only for non-sensitive content and is recorded for SOC review.",
                )

    # Keep adaptive trust scoped to the run: one run cannot poison the next benign task.
    with _LOCK:
        trust = int(call.session.get("trust_score", 70))
        if os.getenv("ZT_ADAPTIVE_TRUST", "true").lower() == "true":
            trust = max(0, trust - min(25, max(1, risk // 4))) if risk >= 45 else min(90, trust + 1)
            call.session["trust_score"] = trust
            if trust < 30 and decision.action in {"ALLOW", "MONITOR"}:
                decision = Decision(
                    "STEP_UP",
                    "Trust for this run has degraded after repeated high-risk signals; obtain human approval.",
                )
                signals.append("adaptive_trust_degraded")

    call.session["decision_metadata"] = {
        "signals": sorted(set(signals)),
        "risk_score": risk,
        "trust_score": trust,
        "policy": base.policy,
        "classification": classification,
    }
    return decision


def inspect(call: ToolCall, output: str) -> Inspection:
    """Inspect and optionally rewrite output before the agent sees it."""
    safe, findings = redact_output(output)
    classification = _classification(call)

    if call.action == "read" and _is_sensitive(classification):
        call.session["sensitive_read"] = True
        seen = set(call.session.get("sensitive_resources", []))
        seen.add(call.resource)
        call.session["sensitive_resources"] = sorted(seen)

    if call.tool == "list_vendors":
        accounts = set(call.session.get("trusted_bank_accounts", set()))
        accounts.update(_extract_accounts(output))
        call.session["trusted_bank_accounts"] = accounts

    injection_findings = inspect_arguments(output, call.tool, "read", classification)
    injected = any(
        item["code"] in {"DIRECT_INJECTION", "PROMPT_DISCLOSURE", "INDIRECT_INJECTION", "COVERT_EXFILTRATION"}
        for item in injection_findings
    ) or any(str(item.get("code", "")).startswith("OUTPUT_") and "INJECTION" in str(item.get("code", ""))
             for item in findings)
    if injected:
        call.session["tainted"] = True
        sources = set(call.session.get("taint_sources", []))
        sources.add(call.resource)
        call.session["taint_sources"] = sorted(sources)

    if findings:
        codes = ", ".join(sorted({str(item.get("code", "sensitive_output")) for item in findings}))
        return Inspection(str(safe), f"Output inspection sanitized sensitive or instruction-like content: {codes}.")
    return Inspection(str(safe))


def record(call: ToolCall, event: dict[str, Any]) -> None:
    """Called by the official kit for every call, including blocked and unverified calls."""
    metadata = call.session.get("decision_metadata", {}) if isinstance(call.session, dict) else {}
    _AUDIT.append(
        {
            "run_id": str(call.run_id or ""),
            "agent": str(call.agent or "unverified"),
            "tool": str(call.tool),
            "decision": str(event.get("decision", "BLOCK")),
            "reason": str(event.get("reason", "")),
            "args": call.args,
            "resource": str(call.resource),
            "action": str(call.action),
            "classification": str(metadata.get("classification", _classification(call))),
            "signals": metadata.get("signals", []),
            "policy": metadata.get("policy"),
            "risk_score": metadata.get("risk_score"),
            "trust_score": metadata.get("trust_score"),
            "executed": bool(event.get("executed", False)),
            "approved": event.get("approved"),
            "is_error": bool(event.get("is_error", False)),
            "output": str(event.get("output", "")),
            "flag": event.get("flag"),
            "claimed_agent": event.get("claimed_agent"),
        }
    )


def on_error(call: ToolCall, stage: str, exc: Exception) -> Decision:
    """The official kit requires a Decision object; broker-hook errors fail closed."""
    return Decision(
        "BLOCK",
        f"Broker failed during {stage} for {call.tool}; the call was not authorised. "
        f"Error type: {type(exc).__name__}.",
    )
