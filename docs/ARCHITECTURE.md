# Architecture

Agent runtime → ZeroTrust MCP broker → Acme Global MCP server → 26 mock tools/resources.

The broker is the policy enforcement point. Its decision context is agent identity, requested tool, structured arguments, resource classification, policy and detection signals. It emits ALLOW, ALLOW WITH MONITORING, STEP-UP VALIDATION or BLOCK with an explanation and remediation.

The current repository implements the policy/risk/audit core and a REST gate. The Sentinel-specific MCP transport adapter must be connected after inspecting the supplied sandbox kit. SOC dashboard and cross-agent trust propagation are planned differentiators, not yet implemented.
