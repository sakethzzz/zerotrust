# Aegis architecture

Agent → Sentinel identity verification → Aegis inline MCP broker → Acme Global tools. The broker evaluates verified identity, tool, arguments, resource classification, operation and session context. It combines least-privilege policy with offline injection, DLP and privilege-abuse signals to emit ALLOW, MONITOR, STEP_UP or BLOCK.

The broker inspects tool outputs before they return to the agent and records decisions, output transformations and sandbox outcomes in a SHA-256 chained JSONL audit stream. Policy YAML is reloaded when its modification time changes, without restarting the process. A SOC dashboard reads the audit stream locally.

The broker trusts only the verified call.agent object. It never reads runner-only admin secrets or calls runner-only interfaces. Decision logic is deterministic, CPU-only and has no external model/API dependency.
