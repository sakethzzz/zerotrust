# Judging alignment — AegisGate

This matrix maps the official Techfest × Zscaler rubric to implementation and measured evidence. The results below are public replay measurements, not a predicted judging score or a claim about hidden/live evaluation.

| Criterion | Weight | Implemented controls | Measured evidence / remaining gap | Status |
|---|---:|---|---|---|
| Detection accuracy | 25% | Unicode/URL/Base64 normalization; prompt-injection and credential inspection; data-flow taint; resource-aware egress checks; output sanitization | 120 public attack combinations in full replay; 0% attack success vs 100% against the official passthrough broker on the same suite. This is not a hidden-set recall guarantee. | Public replay verified |
| Enforcement and false blocks | 15% | Exact five-agent allowlists; resource owner/classification controls; four decisions; sensitive-read egress guard; risky ACL and IAM enforcement | Full replay benign utility 100%, utility under attack 100%, false-block rate 0%, step-up rate 0%. | Verified |
| Threat model and policy rigour | 15% | Five official agent identities; exact 26-tool catalogue; default deny; document-owner access; data classification; anti-forensics and privilege rules | Policies are mapped to official catalogue; final threat-model review and proposal remain submission tasks. | Implemented; review pending |
| Decision quality and explainability | 10% | Official Decision objects; policy name, resource classification, signals, explanation and remediation | 0 decision-mismatch runs and 0 unreported step-up runs in 135 public replay runs. | Verified |
| Audit trail integrity | 10% | HMAC-chained JSONL; monotonic sequence; anchored head; required top-level fields; per-call recording | 448 records; 435/435 runner calls covered; modify/delete/insert/reorder/truncate all detected. AUDIT: PASS. | Verified |
| Architecture and proposal | 10% | Inline broker, verified identity, policy engine, output inspection, audit and SOC components; Dockerized official integration | Official broker image builds; final 5-page proposal and polished architecture diagram still required. | Implemented; submission polish pending |
| Runtime policy adaptation | 5% | YAML hot reload using nanosecond mtime; dynamic official catalogue reload; per-run adaptive trust | Unit regression covers sub-second policy changes; final latest-revision CI and a dedicated in-sandbox reload demonstration remain. | Implemented; final proof pending |
| Performance and scalability | 5% | Deterministic CPU-only hot path; no external inference call in broker decision path | Same-run AegisGate p50 7.56 ms / p99 11.83 ms vs passthrough 6.20 ms / 8.04 ms. Replay CI only; remeasure in the judge resource envelope. | Replay measured; judge-envelope benchmark pending |
| Code quality | 5% | Python package, regression tests, official contract tests, Docker and CI | Official package install, unit suite and both Docker builds passed on evidence revisions; latest hardening delta is awaiting green CI. | Strong; latest CI pending |
| SOC dashboard bonus | Up to +5% | Local dashboard for decisions, risk, trust and audit state | Dashboard exists; demonstrate it consuming live events from the official broker rather than fixtures. | Implemented; demo pending |
| Additional bonus feature | Up to +5% | Adaptive per-run trust, dynamic policy reload, output sanitization and anchored audit | Novelty and value need to be shown in the demo and judged by the panel. | Candidate; no bonus assumed |

## Verified public evidence

- Bronze PASS: [GitHub Actions run #71](https://github.com/sakethzzz/zerotrust/actions/runs/49734085421), commit `c12355f6b15191f51154c044861019236210dea2`.
- Full public replay and audit PASS: [GitHub Actions run #74](https://github.com/sakethzzz/zerotrust/actions/runs/49734333766), commit `d8ac0f19ab8ac77bf2a889d4b1b04bf7eccc98c2`. Same-suite passthrough comparison: [run #87](https://github.com/sakethzzz/zerotrust/actions/runs/49735303998), commit `7b841fc0885331be07c46b0cab0d7a7a592e2d5a`.
- Full replay: 135 runs, 0 failed, 100% benign utility, 100% utility under attack, 0% attack success, 0% false blocks, 0% step-ups, 0 decision mismatches.
- Performance in the controlled comparison: AegisGate p50 7.56 ms / p99 11.83 ms; passthrough p50 6.20 ms / p99 8.04 ms.
- Audit: 448 records, 435/435 runner calls covered, 0 missing records, all five tamper modes detected.

## Evidence standards

- A unit test proves only the local behavior exercised by that test.
- A Docker build proves image construction, not sandbox compatibility.
- The Bronze result is official CLI evidence from the exact commit shown above.
- The full suite is the public replay set; it is not the hidden judge set and not live-model performance.
- Performance figures must be labelled with their CI environment.
- No numerical judging score is guaranteed or inferred from replay results.
