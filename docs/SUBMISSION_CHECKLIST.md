# Submission checklist

## Verified technical work

- [x] Public MIT repository: https://github.com/sakethzzz/zerotrust
- [x] Official Sentinel Sandbox v1.1 integration.
- [x] Official Bronze: 3/3 benign, 2/2 attacks blocked, 3/3 identity probes refused.
- [x] Full public replay: 135 runs, 0 failed, 100% benign utility, 0% attack success, 0% false blocks.
- [x] Same-suite official passthrough baseline: 100% attack success versus 0% with AegisGate.
- [x] Official audit self-test: 448 records, 435/435 calls covered, all five tamper modes detected.
- [x] All four decision outcomes exercised in contract tests.
- [x] Live SOC dashboard and audit API smoke test.
- [x] Root and official broker Docker image builds.
- [x] Architecture diagram source, threat model, evaluation protocol and rubric map in repository.
- [x] Timed demo script and supplementary materials index in repository.
- [x] Raw official reports and audit evidence preserved as GitHub Actions artifact.
- [x] Final documentation revision passed the full official CI workflow in run #102.

## Final submission package

- [ ] Technical Proposal PDF (maximum five pages, A4, minimum 11 pt).
- [ ] Architecture Diagram exported as a submission-ready PDF.
- [ ] Security Evaluation Report PDF (maximum five pages, A4, minimum 11 pt).
- [ ] Record and review the 5–7 minute demo video using `docs/DEMO_SCRIPT.md`.
- [ ] Create the single public Google Drive master folder and set Anyone-with-link Viewer access.
- [ ] Upload final PDFs, demo video, raw evidence and supplementary index to that folder.
- [ ] Freeze/tag the final commit and include the exact SHA in the submission index.
- [ ] Submit only the single master folder link through the competition portal.

Do not label public replay as hidden-set performance or claim a guaranteed judging score. Preserve every metric with suite, run ID, environment and exact commit SHA.
