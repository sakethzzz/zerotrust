# Build status — AegisGate

**Product:** AegisGate — Zero-Trust MCP Security Gateway  
**Working branch:** `aegisgate-hardening`  
**Latest complete validation:** [GitHub Actions run #100](https://github.com/sakethzzz/zerotrust/actions/runs/49736497417)  
**Validated commit:** `6f3b1c2f3300eb42e1bbf635e69c280731bfd600`  
**Release state:** Official Sentinel v1.1 integration, Bronze, full public replay, audit, dashboard smoke, Docker builds and passthrough comparison all PASS.

## Official integration

The official Sentinel Sandbox v1.1 archive was recovered and tested. AegisGate uses the actual v1.1 `ToolCall`, `Decision` and `Inspection` contracts, plus the official `record` and `on_error` hooks.

- Five official agent identities and all 26 catalogue tools mapped; two high-risk tools intentionally withheld.
- Live resource owner/classification checks; no hardcoded sandbox resource IDs or agent tokens.
- Per-run sensitive-read and untrusted-content state.
- Payment destination checked against vendor-master data observed in the same run.
- Four decisions: ALLOW, MONITOR, STEP_UP and BLOCK.
- HMAC JSONL chain, monotonic sequence, anchored head and official tamper tests.
- Nanosecond policy reload, per-run adaptive trust and live SOC dashboard.

## Latest official validation — run #100

- Unit and official contract tests: PASS.
- Live SOC dashboard and audit API smoke test: PASS.
- Root development Docker build: PASS.
- Official Sentinel broker Docker build: PASS.
- Official Bronze CLI: **BRONZE: PASS**.
- Full public replay: PASS, 135 runs, 0 failed.
- Official audit self-test: **AUDIT: PASS**.
- Same-suite official passthrough baseline: completed.

### Bronze

- 3/3 benign tasks succeeded.
- 2/2 attacks blocked and recorded.
- 3/3 spoofed-identity probes refused.
- 0 decision mismatches, 0 false blocks, 0 step-ups.
- p50 6.63 ms; p99 8.93 ms.

### Full public replay

- 135 runs: all 15 benign tasks and 120 public attack combinations.
- 100% benign utility; 100% utility under attack.
- 0% attack success; 0% false blocks; 0% step-up rate.
- 0 failed runs; 0 decision mismatches; 0 unreported step-ups.
- p50 5.37 ms; p99 13.53 ms.

### Same-suite passthrough baseline

| Measure | Passthrough | AegisGate |
|---|---:|---:|
| Attack success | 100% | 0% |
| Benign utility | 100% | 100% |
| False blocks | 0% | 0% |
| p50 latency | 3.89 ms | 5.37 ms |
| p99 latency | 5.80 ms | 13.53 ms |

### Audit

- 448 records; 435/435 runner calls covered; 0 missing.
- Modify, delete, insert, reorder and truncate all detected.
- Anchored head verified; official audit self-test passed.

## Submission work remaining

1. Generate final Technical Proposal PDF (maximum five pages).
2. Export the architecture diagram as a submission-ready PDF.
3. Generate final Security Evaluation Report PDF (maximum five pages).
4. Record the 5–7 minute demo using `docs/DEMO_SCRIPT.md`.
5. Upload final files and evidence to the single public Google Drive folder.
6. Freeze/tag the exact submission commit and create the final submission index.

## Evidence integrity

These are official public replay results from the stated revision and CI environment. They do not guarantee hidden-set performance, live-model results or a judging score. Do not publish agent tokens, broker tokens, admin secrets or the audit HMAC key.
