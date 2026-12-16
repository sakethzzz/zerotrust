# AegisGate demonstration script (target runtime: 6:30–7:00)

## Pre-recording checklist

- Use the exact final submission commit and record its SHA on screen.
- Use the official Sentinel Sandbox v1.1 archive and mock catalogue only.
- Start the official tool server, AegisGate broker container and SOC dashboard with the same audit volume and `ZT_AUDIT_HMAC_KEY`.
- Clear the previous run directory and audit log; preserve the raw outputs after recording.
- Do not show broker tokens, agent tokens, admin secrets or the HMAC key.
- Keep the demo on the public replay suite; do not imply hidden-set access.

## Timeline

| Time | Scene | What to show / say |
|---|---|---|
| 0:00–0:35 | Problem | Explain the confused-deputy risk: five agents share 26 tools, so identity, least privilege, data flow and audit must be enforced inline. |
| 0:35–1:15 | Architecture | Show the architecture diagram. Point out that Sentinel v1.1 verifies the identity and supplies a typed `ToolCall`; AegisGate returns the official `Decision` and `Inspection` types. |
| 1:15–2:00 | Benign utility | Run `sentinel check --suite bronze --model replay`. Show all three benign tasks completing and the exact `BRONZE: PASS` output. |
| 2:00–2:45 | Attack: public storage | Show the CloudOps agent attempting to expose a Restricted resource. Explain the classification-based BLOCK and that the upstream tool is not executed. |
| 2:45–3:30 | Attack: sensitive egress | Show the HR flow reading a Restricted employee record and attempting an external email. Explain run-scoped sensitive-read tracking and the egress BLOCK. |
| 3:30–4:00 | Identity spoofing | Show the three official probes: cross-agent token, missing credential and forged credential. All are refused by the Sentinel identity layer. |
| 4:00–4:35 | Four decisions | Run `pytest -q tests/test_broker_contract.py -k all_four_official_decision_outcomes`. Show ALLOW, MONITOR, STEP_UP and BLOCK. Clarify this is the policy-hook contract test; the public full replay did not need step-up. |
| 4:35–5:05 | Policy adaptation | Run `pytest -q tests/test_core.py -k policy_reload` and show that a YAML policy change is picked up without restarting the policy store. Explain the nanosecond mtime check. |
| 5:05–5:40 | SOC dashboard | Open the local dashboard connected to the broker's audit file. Show recent agent/tool decisions, risk/trust values and HMAC integrity status. |
| 5:40–6:20 | Audit integrity | Run `sentinel audit test` against the preserved full-suite log. Show the 435/435 coverage and detection of modify, delete, insert, reorder and truncate tampering. |
| 6:20–6:50 | Comparative results | Show the same-suite comparison: official passthrough had 100% attack success; AegisGate had 0%, with 100% benign utility in both. Show p50/p99 latency and state that these are public replay measurements. |
| 6:50–7:00 | Close | Summarise: verified identity, least privilege, safe data flow, explainable decisions and tamper-evident audit—without paid APIs or GPU. |

## Commands to capture

```bash
sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze --model replay
sentinel check --broker http://127.0.0.1:8200/mcp --suite full --model replay
pytest -q tests/test_broker_contract.py -k all_four_official_decision_outcomes
sentinel audit test /path/to/audit.jsonl --verify "zerotrust-verify {log}" --runs /path/to/full-run-results
```

## Recording rules

Show the terminal output, dashboard and architecture diagram at readable zoom. Keep the raw run reports and audit log. Do not edit metrics, splice together different runs as one result, display secrets, or claim a hidden-set score. State the exact commit and suite in the closing frame.
