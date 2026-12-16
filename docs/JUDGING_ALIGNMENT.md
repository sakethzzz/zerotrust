# Judging alignment — AegisGate

This matrix maps the official Techfest × Zscaler rubric to implemented controls and the evidence required for a defensible score. It is an implementation/evidence map, **not a predicted score**.

| Criterion | Weight | Implemented evidence | Remaining proof / gap | Status |
|---|---:|---|---|---|
| Detection accuracy | 25% | Offline prompt-injection, credential, PII-egress, bulk-access and privilege-abuse detectors; output inspection; normalization hardening | Official public-suite recall/FNR and attack success metrics; bypass corpus with reproducible results | Partial |
| Enforcement and false-block rate | 15% | Four decisions; allowlists; destructive-operation step-up; fail-closed audit behavior | Official benign completion and false-block rate; prove denied calls never reach upstream tools | Partial |
| Threat model and policy rigour | 15% | Threat model; five role profiles; default deny; trust boundaries and limitations | Map all 26 official tools/resources/operations; justify every grant and approval gate | Partial |
| Decision quality and explainability | 10% | Risk score, signal codes, policy name, plain-language explanation and remediation | Capture official runner decisions; verify explanation semantics and STEP_UP approval flow | Partial |
| Audit trail integrity | 10% | SHA-256 chained JSONL, independent verifier, fail-closed behavior; multi-instance continuity regression test | Official audit self-test, crash/restart and tamper test evidence; assess cross-process writer assumptions | Partial |
| Architecture and proposal | 10% | Architecture document/diagram, threat model, proposal draft, containerized broker | Final 5-page proposal with exact contracts, measured architecture and official evidence | Partial |
| Runtime policy adaptation | 5% | YAML mtime reload and adaptive per-agent/per-run trust | Live policy-reload test in official sandbox; demonstrate scoped trust isolation and no restart | Partial |
| Performance and scalability | 5% | Deterministic CPU-only decision path; no model/API call in hot path | Measure p50/p99 under official 4-vCPU/8-GB/no-internet limits and concurrency | Unverified |
| Code quality | 5% | Python package, tests, MIT license, Docker, GitHub Actions | Full integration tests, type/lint/security checks and review of exact frozen commit | Partial |
| SOC dashboard bonus | Up to +5% | Local dashboard with decisions, risk, trust and audit integrity | Demonstrate live events from the official broker; ensure no mock data is presented as live | Implemented; demo pending |
| Additional bonus feature | Up to +5% | Adaptive trust and runtime policy reload are candidates for the extra feature | Judges must accept novelty and see reproducible evidence; no bonus assumed | Unverified |

## Evidence standards

- A unit test proves only the local behavior exercised by that test.
- A Docker build proves image construction, not sandbox compatibility.
- GitHub Actions success proves only the steps in that workflow.
- Bronze requires the official CLI to report BRONZE: PASS, with three benign tasks completed, both Bronze attacks blocked and recorded, and spoofed identities refused.
- Public-suite metrics must come from the official runner and include the suite, run identifier, configuration and exact commit.
- No score, metric, screenshot or dashboard state may be fabricated or extrapolated from synthetic fixtures.

## Highest-value order of work

1. Official v1.1 hook and audit contract compatibility.
2. Exact 26-tool least-privilege mapping.
3. Bronze pass with raw evidence.
4. Public replay evaluation focused on detection recall and benign false blocks.
5. Audit self-test and policy-adaptation evidence.
6. Performance measurements in the judge resource envelope.
7. Final proposal, report, demo and supplementary index.
