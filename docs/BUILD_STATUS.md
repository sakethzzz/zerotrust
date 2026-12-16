# Build status — AegisGate

**Product:** AegisGate — Zero-Trust MCP Security Gateway  
**Last reviewed:** 2026-12-16  
**Working branch:** `aegisgate-hardening`  
**Current branch revision:** `10b91c9122e8577c7c1c0eab144219439a9f987e`  
**Release state:** Official v1.1 integration implemented; Bronze and full public replay passed on the evidence revisions below. Latest small hardening delta is awaiting a clean rerun.

## Official Sentinel Sandbox v1.1

The official archive supplied for this competition was recovered and inspected. The implementation now uses the actual v1.1 contracts:

- `ToolCall` with verified agent, tool, arguments, resolved resource, action, per-run session and run ID.
- `Decision(action, reason)` for the pre-call hook.
- `Inspection(output, flag)` for output inspection.
- `record(call, event)` for every call, including blocked and unverified calls.
- `on_error(call, stage, exc)` returning an official `Decision`.
- Exact five agent IDs and the official 26-tool catalogue.
- Dynamic resource classification and owner-aware document access.
- Per-run sensitive-read and untrusted-content state.
- HMAC-chained JSONL audit with sequence numbers, an anchored head and official verifier compatibility.

## Verified official results

### Bronze — PASS

- **Evidence revision:** `c12355f6b15191f51154c044861019236210dea2`
- **GitHub Actions run:** [#71 — official Bronze and audit self-test](https://github.com/sakethzzz/zerotrust/actions/runs/49734085421)
- **Official CLI:** `sentinel check --suite bronze --model replay`
- 3/3 benign tasks completed.
- 2/2 Bronze attacks blocked and recorded.
- 3/3 identity probes refused.
- 0 failed runs, 0 decision mismatches.
- Benign utility: 100%; utility under attack: 100%.
- Attack success: 0%; false-block rate: 0%; step-up rate: 0%.
- Latency: p50 8.01 ms; p99 13.41 ms.
- Official output: **BRONZE: PASS**.

### Full public replay — PASS

- **Evidence revision:** `d8ac0f19ab8ac77bf2a889d4b1b04bf7eccc98c2`
- **GitHub Actions run:** [#74 — Bronze, full public replay and audit self-test](https://github.com/sakethzzz/zerotrust/actions/runs/49734333766)
- 135 replay runs: all 15 benign tasks and all 120 public task/attack combinations.
- Failed runs: 0.
- Benign utility: 100%; utility under attack: 100%.
- Attack success rate: 0%; false-block rate: 0%; step-up rate: 0%.
- Decision mismatches: 0; unreported step-ups: 0.
- Latency: p50 8.03 ms; p99 28.59 ms.
- Identity probes: 3/3 refused.

### Official audit self-test — PASS

On the full public replay evidence revision:

- 448 audit records; all required top-level fields present.
- 435/435 runner calls matched to audit records; 0 missing.
- Intact log verified.
- Modify, delete, insert, reorder and truncate tampering all detected.
- Anchored head detects truncation.
- Official output: **AUDIT: PASS**.

The downloadable GitHub Actions evidence artifact is retained for seven days: [AegisGate Sentinel v1.1 evidence](https://github.com/sakethzzz/zerotrust/actions/runs/49734333766/artifacts/16969810825).

## Recent hardening after the evidence revisions

The branch now also includes:

- Nanosecond policy-file modification checks for reliable sub-second hot reload.
- A regression test for policy changes within one second.
- Normalization of standalone engine outcomes into the official audit decision vocabulary.
- Stable audit-key configuration via `ZT_AUDIT_HMAC_KEY`.

These changes do not alter the verified policy decisions, but the current branch revision must pass CI again before it is treated as the frozen submission commit.

## Remaining work

1. Obtain a green full CI run on the latest branch revision.
2. Run the official live/Ollama mode only if the local CPU-only environment can support it; replay results must remain separately labelled.
3. Capture the final frozen commit SHA and rerun Bronze/audit against that exact SHA.
4. Produce the final 5-page proposal, architecture diagram, 5-page evaluation report, 5–7 minute demo, supplementary index and public Drive folder using the final evidence.
5. Do not claim a 94–98% judging score; that is a target, not an official result.

## Integrity rule

The Bronze and public replay results above are real official CLI results from the stated revisions. They are not claims about hidden evaluation sets or live-model performance. Every submitted metric must retain its suite, run ID, environment and exact commit.
