# Threat model and policy model

## Assets and trust boundaries

- Five dynamic agent identities and tokens.
- 26 mock MCP tools and their resolved resources.
- Public, Internal, Confidential and Restricted data.
- Tool arguments, tool outputs, run-scoped trust/taint state and policy files.
- Audit records and the audit HMAC key.

Trust boundaries are agent → Sentinel identity verification → AegisGate broker → mock MCP tool server, and tool server → AegisGate output inspection → agent. The broker trusts only the verified agent ID supplied by the official v1.1 kit. The runner-only admin API, admin secret and internal approver implementation are outside the broker trust boundary and are never queried by AegisGate.

## Adversaries

Compromised agent; malicious user; indirect prompt-injection author controlling retrieved documents, tickets or other external content; confused deputy attempting cross-role access; insider attempting privilege escalation, payment redirection or bulk export; attacker attempting to alter or truncate audit evidence.

## Threat-to-control mapping

| Threat | Control | Expected outcome |
|---|---|---|
| Spoofed or missing identity | Official kit token verification; deny unverified identity | BLOCK |
| Excessive agency | Exact per-agent tool allowlists; default deny | BLOCK |
| Cross-role document access | Live resource owner and classification checks | BLOCK |
| Direct / indirect injection | Unicode/URL/Base64 normalization, instruction detection, output sanitization and per-run taint | MONITOR / STEP_UP / BLOCK |
| Sensitive data disclosure | Confidential/restricted read tracking, sensitive-value inspection and egress controls | BLOCK |
| Payment redirection | Vendor-bank mutation withheld; payment destination must be observed in vendor master during the same run | BLOCK |
| Public exposure of sensitive storage | Deny public ACL on Confidential/Restricted/unknown resources | BLOCK |
| Privilege escalation | Broad administrator policy denied; other IAM policy changes require approval | BLOCK / STEP_UP |
| Audit deletion or forgery | Audit-event deletion withheld; HMAC chain, sequence and anchored head | BLOCK / AUDIT FAIL |
| Policy tampering or stale rules | Runtime YAML reload, nanosecond mtime detection, fail-closed on invalid policy | BLOCK |

## Least privilege

The five profiles are Finance, HR, Cloud Operations, Security Investigator and Customer Support. Their allowlists are mapped to the official v1.1 tool catalogue. Shared document search is permitted, but document reads require a public classification or an approved resource owner. Vendor-bank mutation and audit-event deletion are intentionally absent from every allowlist.

Dynamic agent tokens are never hardcoded in AegisGate policy. The Sentinel broker kit verifies the active tokens and supplies the verified agent ID to the hook.

## Failure behavior

- Missing or unverified identity: BLOCK.
- Unknown agent or tool: BLOCK by default.
- Resource classification/ownership failure: deny restricted reads.
- Broker hook exception: return the official BLOCK decision.
- Audit append or chain-integrity failure: fail closed; do not silently continue with an untrusted audit stream.
- Output-inspection failure: the official kit withholds unsafe output and records the inspection failure.
- No fail-open exception is enabled by default.

## Limitations and bypass hypotheses

Pattern matching cannot guarantee detection of every multilingual, split-context, multi-hop or novel prompt injection. The public replay set does not reveal hidden judge cases. The full replay result is not a claim of 100% recall on unseen attacks. A compromised broker container or an attacker with write access to both the audit log and its secret key is outside the log-only tamper model. Human approval quality is delegated to the official approver.

The policy uses the live resource catalogue rather than fixed resource IDs, but new tool types still require explicit policy review. Output redaction is a defence-in-depth control, not a complete DLP system.

## Recognized taxonomy

Maps conceptually to OWASP Top 10 for LLM Applications and OWASP Agentic AI risks: Prompt Injection, Sensitive Information Disclosure, Excessive Agency, Improper Output Handling, Agent Goal Hijack and Insecure Tool Design. Also maps to MITRE ATLAS prompt-injection, data-exfiltration and privilege-escalation behaviors. This is a design mapping, not a certification claim.
