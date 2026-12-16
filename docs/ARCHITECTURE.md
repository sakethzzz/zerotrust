# AegisGate architecture

AegisGate is an inline enforcement point between the official Sentinel Sandbox agent-facing MCP endpoint and the mock Acme Global tool server. The official broker kit performs token verification and supplies a typed `ToolCall`; AegisGate never trusts a caller-supplied identity or reads runner-only administration secrets.

## Architecture diagram

```mermaid
flowchart LR
    A[AI Agent] --> S[Sentinel v1.1 Broker Kit]
    S -->|Verified ToolCall| D[AegisGate decide]
    C[Read-only Sentinel Catalogue] --> D
    P[Hot-reload YAML Policies] --> D
    X[Per-run Session State] <--> D
    D -->|ALLOW / MONITOR| U[Mock MCP Tool Server]
    D -->|STEP_UP| H[Local Approval Service]
    D -->|BLOCK| N[Denied; no upstream call]
    U -->|Tool result| I[AegisGate inspect]
    I -->|Inspection output| S
    D --> R[record hook]
    I --> R
    R --> J[HMAC JSONL + anchored head]
    J --> V[Verifier]
    J --> Q[SOC Dashboard]
```

## Request path

1. The Sentinel v1.1 broker kit verifies the agent token against its active catalogue and resolves the tool, action and resource.
2. It passes a `ToolCall` containing the verified agent ID, tool name, JSON arguments, resolved resource, action, per-run session and run ID.
3. AegisGate applies the agent allowlist, resource-owner policy, live classification, data-flow state and offline inspection signals.
4. The hook returns the official `Decision(action, reason)`: ALLOW, MONITOR, STEP_UP or BLOCK.
5. BLOCK stops the upstream call. STEP_UP delegates to the official local approver. ALLOW and MONITOR continue to the mock tool server.
6. The return hook produces the official `Inspection(output, flag)`, sanitizing high-confidence instruction injection and credential-like output before the agent receives it.
7. The official `record(call, event)` hook writes one audit record for each call, including blocked and unverified calls.

## State and policy

- Five exact roles are mapped to the official 26-tool catalogue. The policy intentionally withholds vendor-bank mutation and audit-event deletion.
- Resource access uses the live Sentinel resource catalogue: classification, owner and external-content metadata are not duplicated as hardcoded resource IDs.
- Finance vendor-payment destinations are accepted only when observed in vendor-master output during the same run.
- Confidential/restricted reads set a run-scoped data-flow flag; external or customer-facing egress is denied when it would expose that data.
- Instruction-like content found in returned data is sanitized and taints only that run; subsequent state-changing actions require approval.
- YAML policy reload uses nanosecond modification timestamps. Adaptive trust is scoped to the current run, preventing one task from poisoning another.

## Audit and operations

The audit stream is JSONL with required top-level fields, monotonic sequence numbers, an HMAC-SHA256 chain and a separately authenticated head sidecar. The verifier detects record modification, deletion, insertion, reordering and truncation. A stable `ZT_AUDIT_HMAC_KEY` should be configured when audit continuity must survive broker-token rotation.

The broker decision path is deterministic and CPU-only. It does not call an external LLM, paid API or runner-only administrative endpoint. The dashboard reads local audit data; it is not itself an enforcement component.
