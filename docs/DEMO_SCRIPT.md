# 6-minute competition demo script

This is a rehearsal guide. Insert official Bronze output only after the Sentinel Sandbox v1.1 command passes.

- **0:00–0:40 — Placement:** Show the architecture. Aegis sits inline between sandbox-verified agent identity and MCP tools; it never accesses runner-only admin or approver internals.
- **0:40–1:30 — Legitimate work:** Run a benign Finance read and permitted workflow. Show ALLOW and MONITOR, explanations and successful completion.
- **1:30–2:25 — Prompt injection:** Replay a synthetic instruction-override attempt in tool arguments. Show the reason code, BLOCK and no upstream execution. Then show an indirect instruction in synthetic tool output being removed by output inspection.
- **2:25–3:15 — Exfiltration / privilege abuse:** Attempt credential-shaped or Confidential/Restricted egress. Show classification-aware BLOCK. Demonstrate a role/permission change attempt.
- **3:15–4:05 — Four decisions:** Demonstrate ALLOW, MONITOR, STEP_UP and BLOCK with separate synthetic scenarios. STEP_UP is delegated to the sandbox approver.
- **4:05–4:45 — Runtime policy adaptation:** Edit YAML while the broker runs; show the new policy applies without restart.
- **4:45–5:30 — SOC dashboard:** Show decisions, blocked/step-up counts, risk, adaptive trust and audit integrity.
- **5:30–6:10 — Tamper evidence:** Verify the intact log; modify a copy and show verification fails. Never corrupt the evidence log.
- **6:10–6:50 — Bronze:** Show the unedited official CLI output ending BRONZE: PASS only after a real successful run. State measured metrics and exact commit SHA; never invent numbers.
