# Submission checklist

## Verified technical work

- [x] Public MIT repository exists: https://github.com/sakethzzz/zerotrust
- [x] Official Sentinel Sandbox v1.1 hook integration implemented.
- [x] Official `sentinel check --suite bronze` printed `BRONZE: PASS` on evidence commit `c12355f6b15191f51154c044861019236210dea2`.
- [x] All three Bronze benign tasks completed.
- [x] Both Bronze attacks blocked and recorded.
- [x] All three spoofed-identity probes refused.
- [x] Full public replay passed: 135 runs, 0 failed, 0 attack success, 0 false blocks on evidence commit `d8ac0f19ab8ac77bf2a889d4b1b04bf7eccc98c2`.
- [x] Official audit self-test passed: 435/435 runner calls covered; modify, delete, insert, reorder and truncate tampering detected.
- [x] Architecture diagram and threat model documented in the repository.
- [x] Raw Bronze/full reports and audit evidence preserved as GitHub Actions artifacts.

## Final submission package

- [ ] Re-run Bronze, full public replay and audit self-test on the final frozen commit SHA.
- [ ] Freeze and publish the exact submission commit/tag after latest CI is green.
- [ ] Technical Proposal PDF (maximum 5 pages, A4, minimum 11 pt).
- [ ] Architecture diagram exported as a submission-ready asset.
- [ ] Security Evaluation Report PDF (maximum 5 pages, A4, minimum 11 pt).
- [ ] 5–7 minute demo video showing benign utility, both Bronze attacks, all four decisions, policy reload, dashboard and audit tamper detection.
- [ ] Supplementary Materials Index.
- [ ] One public Google Drive master folder with Anyone-with-link viewer access.
- [ ] Portal submission points to the single master folder.
- [ ] Team can explain the policy model, threat assumptions, public replay results, limitations and bypass hypotheses.

Do not label public replay as hidden-set performance or claim a 94–98% judging score. Preserve each metric with its suite, run ID, environment and exact commit SHA.
