# AegisGate supplementary materials index

**Competition:** Techfest, IIT Bombay × Zscaler — ZeroTrust AI: Securing the Agentic Enterprise  
**Project:** AegisGate — Zero-Trust MCP Security Gateway  
**Repository:** https://github.com/sakethzzz/zerotrust  
**License:** MIT  
**Validated source revision:** `cbd85e1073fea1ea75dc5dafdb5c6e62d36809c3`  
**Latest official evidence:** [GitHub Actions run #99](https://github.com/sakethzzz/zerotrust/actions/runs/49735970046)  
**Evidence artifact:** [AegisGate official v1.1 evidence ZIP](https://github.com/sakethzzz/zerotrust/actions/runs/49735970046/artifacts/16970441144)

## Required submission files

1. Technical Proposal — PDF, maximum five pages.
2. Architecture Diagram — one-page PDF; editable Mermaid source in `docs/ARCHITECTURE.md`.
3. Security Evaluation Report — PDF, maximum five pages.
4. Public source repository — MIT licence and exact final commit SHA.
5. Bronze proof — official Sentinel v1.1 CLI output and raw run results.
6. Demo video — 5–7 minutes, following `docs/DEMO_SCRIPT.md`.
7. Supplementary index — this file.
8. Audit evidence — JSONL log, anchored head, official audit self-test and call-coverage report.

## Verified technical evidence

- Bronze PASS, full public replay PASS, audit PASS, dashboard smoke PASS and both Docker builds PASS: [run #99](https://github.com/sakethzzz/zerotrust/actions/runs/49735970046).
- 135 public full-suite runs; 100% benign utility; 0% attack success; 0% false blocks.
- Same-suite passthrough baseline: 100% attack success.
- Audit: 448 records; 435/435 runner calls covered; 0 missing; all five tamper modes detected.

## Technical documentation

- `README.md` — overview, setup and official integration.
- `docs/THREAT_MODEL.md` — assets, adversaries, trust boundaries and mitigations.
- `docs/ARCHITECTURE.md` — architecture diagram and runtime data path.
- `docs/EVALUATION.md` — official suite methodology, baseline, metrics and limitations.
- `docs/JUDGING_ALIGNMENT.md` — criterion-to-evidence mapping.
- `docs/BUILD_STATUS.md` — latest verified results and outstanding packaging work.
- `docs/SUBMISSION_CHECKLIST.md` — final packaging checklist.
- `docs/DEMO_SCRIPT.md` — timed 5–7 minute demonstration plan.

## Evidence handling

- Preserve raw reports from the same run as the stated metric.
- Include suite, replay mode, environment, workflow run ID and exact source revision.
- Never publish broker tokens, agent tokens, admin secrets or the audit HMAC key.
- Public replay is not the hidden judge set.
- Set the master Google Drive folder to **Anyone with the link — Viewer** and submit only that single folder link.
