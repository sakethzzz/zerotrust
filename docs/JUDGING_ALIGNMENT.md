# Judging alignment — AegisGate

This matrix maps the official Techfest × Zscaler rubric to implementation and measured public evidence. It is not a predicted judging score.

| Criterion | Weight | Implementation and evidence | Status |
|---|---:|---|---|
| Detection accuracy | 25% | 120 public attack combinations; 0% attack success with AegisGate versus 100% with the official passthrough broker on the same 135-run suite. Detection is layered with policy enforcement; no hidden-set recall claim. | Public replay verified |
| Enforcement and false blocks | 15% | 100% benign utility, 100% utility under attack, 0% false blocks and 0% step-ups in full replay. | Verified |
| Threat model and policy rigour | 15% | Five official identities, exact 26-tool catalogue, default deny, live resource ownership/classification, data-flow egress and least-privilege rules. Threat model documented. | Implemented and documented |
| Explainability and decision quality | 10% | Official typed decisions with reasons, resource, policy and signals; 0 decision mismatches and 0 unreported step-ups. All four outcomes exercised by contract tests. | Verified |
| Audit trail integrity | 10% | 448 records, 435/435 runner calls covered, 0 missing; modify/delete/insert/reorder/truncate all detected; AUDIT: PASS. | Verified |
| Architecture | 10% | Inline Sentinel v1.1 broker, verified identity, policy engine, output inspection, approval path, HMAC audit and SOC dashboard. Architecture diagram and threat model in repository. | Implemented |
| Policy adaptation | 5% | Nanosecond hot reload, live catalogue reload and per-run adaptive trust; sub-second reload regression test. | Verified by tests |
| Performance | 5% | AegisGate p50 5.60 ms / p99 8.15 ms versus passthrough 4.71 ms / 6.37 ms in the same CI run. Judge-envelope benchmark remains separate. | Public replay measured |
| Code quality | 5% | Unit/contract tests, live dashboard smoke, root and official Docker builds, full official CI. | Verified |
| SOC dashboard bonus | Up to +5% | Live audit-schema dashboard, 4-second refresh, HMAC integrity status; smoke test passed. | Implemented |
| Additional bonus | Up to +5% | Per-run adaptive trust, runtime policy reload, output sanitization and anchored audit. Bonus depends on panel judgement. | Candidate; no bonus assumed |

## Latest evidence

- Official Bronze, full public replay, audit, dashboard smoke and baseline: [GitHub Actions run #99](https://github.com/sakethzzz/zerotrust/actions/runs/49735970046).
- Validated source revision: `cbd85e1073fea1ea75dc5dafdb5c6e62d36809c3`.
- Full replay: 135 runs, 0 failed, 100% utility, 0% attack success, 0% false blocks.
- Same-suite baseline: passthrough 100% attack success versus AegisGate 0%.
- Performance: p50 5.60 ms, p99 8.15 ms.
- Audit: 448 records, 435/435 covered, 0 missing, all five tamper modes detected.

## Evidence limits

The public replay is not the hidden judge set. Performance was measured on GitHub-hosted CI, not a controlled judge-resource benchmark. No 94–98% score is guaranteed or claimed.
