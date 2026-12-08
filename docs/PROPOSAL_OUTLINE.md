# Technical proposal — Aegis Zero Trust MCP Broker

## Objective
Aegis inserts an inline policy enforcement point between autonomous agents and enterprise MCP tools. It verifies the sandbox-provided agent identity, enforces role-scoped least privilege, detects prompt injection and sensitive data movement, returns explainable graded trust decisions, and produces tamper-evident audit evidence.

## Threat and policy model
Five Acme Global agent profiles are defined in external YAML. Policy covers agent × tool access, resource sensitivity and approval-required actions. Threat coverage includes prompt injection, indirect prompt injection, sensitive information disclosure, excessive agency, privilege escalation, destructive actions and audit tampering. Mapping is documented against OWASP LLM/Agentic AI risks and MITRE ATLAS.

## Broker architecture
The broker contract hooks run before and after tool execution. The decision hook combines identity, tool, arguments, operation and resource classification. Runtime YAML reload supports policy adaptation without restart. Output inspection redacts high-confidence credentials and removes high-confidence injected instructions. Audit hooks record decisions and outcomes.

## Novelty
Aegis pairs a real-time SOC dashboard with adaptive trust. Suspicious behavior reduces an agent's trust score within its active run/session, increasing enforcement sensitivity. No external model or paid API is required in the decision path.

## Evaluation
Bronze is the mandatory pass/fail gate. All benchmark claims will be taken from official Sentinel replay/live runner output. See EVALUATION.md. No hidden evaluation data or real enterprise data is used.
