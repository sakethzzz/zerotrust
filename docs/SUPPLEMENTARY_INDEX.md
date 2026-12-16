# AegisGate supplementary materials index

**Competition:** Techfest, IIT Bombay × Zscaler — ZeroTrust AI: Securing the Agentic Enterprise  
**Project:** AegisGate — Zero-Trust MCP Security Gateway  
**Repository:** https://github.com/sakethzzz/zerotrust  
**License:** MIT  
**Final commit:** Freeze after the latest green CI run; copy the exact SHA from the submission tag.

## Required submission files

1. **Technical Proposal** — PDF, maximum five pages.
2. **Architecture Diagram** — one-page PDF and editable Mermaid source in `docs/ARCHITECTURE.md`.
3. **Security Evaluation Report** — PDF, maximum five pages.
4. **Public source repository** — MIT licence, exact final commit SHA and reproducible setup instructions.
5. **Bronze proof** — official Sentinel v1.1 CLI output and raw run results.
6. **Demo video** — 5–7 minutes, following `docs/DEMO_SCRIPT.md`.
7. **Supplementary index** — this file.
8. **Audit evidence** — JSONL log, anchored head, official audit self-test output and run coverage report.

## Evidence references

- Bronze PASS: https://github.com/sakethzzz/zerotrust/actions/runs/49734085421
- Full public replay and audit PASS: https://github.com/sakethzzz/zerotrust/actions/runs/49734333766
- Controlled passthrough comparison: https://github.com/sakethzzz/zerotrust/actions/runs/49735303998
- Latest branch CI: inspect the most recent successful run on `aegisgate-hardening` before freezing the commit.

## Technical documentation

- `README.md` — overview, setup and official integration.
- `docs/THREAT_MODEL.md` — assets, adversaries, trust boundaries and mitigations.
- `docs/ARCHITECTURE.md` — architecture diagram and runtime data path.
- `docs/EVALUATION.md` — official suite methodology, metrics and limitations.
- `docs/JUDGING_ALIGNMENT.md` — criterion-to-evidence mapping.
- `docs/BUILD_STATUS.md` — exact verified revisions and outstanding work.
- `docs/SUBMISSION_CHECKLIST.md` — final packaging checklist.
- `docs/DEMO_SCRIPT.md` — timed 5–7 minute demonstration plan.

## Evidence handling

- Preserve raw reports from the same run as the stated metric.
- Include the exact commit, suite, model/replay mode, environment and workflow run ID.
- Never publish broker tokens, agent tokens, admin secrets or the audit HMAC key.
- The public replay suite is not the hidden judge set; do not represent it as such.
- Set the master Google Drive folder to **Anyone with the link — Viewer** and submit only that single folder link.
