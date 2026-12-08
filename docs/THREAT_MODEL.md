# Threat Model

## Assets and trust boundaries
Agent identity tokens; enterprise tools; Public/Internal/Confidential/Restricted resources; policy bundle; audit log; human step-up approver. The broker is the mandatory mediation boundary between agent runtime and MCP tool server. It must treat tool arguments, retrieved documents and tool outputs as untrusted.

## Adversaries
Compromised or misaligned agent; indirect prompt-injection author controlling retrieved content; malicious user; confused-deputy agent; insider attempting cross-agent privilege use; attacker modifying audit records or policy files.

## Threat taxonomy mapping
- OWASP Top 10 for LLM Applications: prompt injection, sensitive information disclosure, improper output handling, excessive agency, system prompt leakage.
- OWASP Agentic AI: agent goal hijack, tool misuse, identity/privilege abuse, inter-agent trust abuse, memory/context poisoning.
- MITRE ATLAS concepts: prompt injection, exfiltration over legitimate channels, abuse of legitimate tools, privilege escalation.

## Controls
1. Authenticate each agent independently; reject missing/invalid identity.
2. Authorize agent × tool × resource sensitivity, not tool name alone.
3. Inspect untrusted content and arguments for instruction override and secrets.
4. Apply graded outcomes and require human approval for high-impact actions.
5. Record every decision in append-only hash-chained JSONL.
6. Verify the chain independently before evidence submission.

## Known limitations
Pattern matching is bypassable through encoding, multilingual phrasing, indirect context and tool-output laundering. The scored MCP adapter, resource catalogue integration, approval handshake and full output-side DLP remain pending the exact Sentinel contract.
