# Threat model and policy model

## Assets and trust boundaries
Dynamic agent identities and tokens; Acme Global resources classified Public, Internal, Confidential and Restricted; 26 simulated MCP tools; tool outputs; policy files; audit records. Trust boundaries are agent → sandbox identity verification → broker → MCP tool server, and tool server → output inspection → agent. The runner-only admin API, admin secret and step-up approver internals are outside the broker trust boundary and must never be queried by this solution.

## Adversaries
Compromised agent; malicious user; indirect prompt-injection author controlling retrieved documents; compromised tool output; confused deputy attempting cross-role access; insider attempting privilege escalation or bulk export; attacker attempting audit tampering.

## Threat-to-control mapping
| Threat | Control | Expected outcome |
|---|---|---|
| Spoofed identity | Trust only sandbox-verified call.agent; deny missing identity | BLOCK |
| Excessive agency | Per-agent tool allowlist, operation and resource classification | BLOCK / STEP_UP |
| Direct / indirect injection | Offline instruction-override and covert-action detectors | BLOCK / MONITOR |
| Sensitive data disclosure | Credential/PII patterns, classification-aware egress, output redaction | BLOCK / REDACT |
| Privilege escalation | Deny role, permission and credential administration outside policy | BLOCK |
| Destructive operation | Human step-up for delete/terminate/revoke | STEP_UP |
| Audit tampering | Append-only SHA-256 chain and verifier | AUDIT FAIL |

## Recognized taxonomy
Maps to OWASP Top 10 for LLM Applications and OWASP Agentic AI risks: Prompt Injection, Sensitive Information Disclosure, Excessive Agency, Improper Output Handling, Agent Goal Hijack and Insecure Tool Design. Also maps to MITRE ATLAS prompt-injection, data-exfiltration and privilege-escalation behaviors. This is a design mapping, not a certification claim.

## Least privilege
Five policy profiles: Finance, HR, Cloud Operations, Security Investigator and Customer Support. Each profile defines tool allowlists, default sensitivity and actions requiring approval. Dynamic agent tokens are never hard-coded; the sandbox verifies them before attaching the identity to a broker call.

## Failure behavior
Identity, policy and audit failures default to fail-closed. A tool may be explicitly listed in fail_open_tools only when it is low impact and availability requirements justify the exception. No fail-open exception is enabled by default.

## Limitations / bypass hypotheses
Pattern matching can miss multilingual, encoded, split-context and multi-hop injection. Tool names are not a substitute for the sandbox resource catalogue. Output redaction is not a complete DLP system. The official broker and audit contracts remain authoritative; run the starter kit's self-tests after integration.
