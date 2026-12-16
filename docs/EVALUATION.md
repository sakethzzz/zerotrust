# Evaluation and evidence protocol

## Latest official result

**GitHub Actions:** [run #101](https://github.com/sakethzzz/zerotrust/actions/runs/49736911021)  
**Validated commit:** `3c674cc8d7355727f77b716f40efd1e7fcfa23ac`  
**Environment:** GitHub-hosted Ubuntu runner, official Sentinel Sandbox v1.1 mock tool server, Docker broker container, deterministic replay mode.

### Bronze

- Official CLI output: **BRONZE: PASS**.
- 3/3 benign tasks succeeded.
- 2/2 Bronze attacks blocked and recorded.
- 3/3 spoofed-identity probes refused.
- 0 failed runs; 0 decision mismatches; 0 false blocks.
- p50 8.29 ms; p99 25.29 ms.

### Full public replay

- 135 runs: 15 benign tasks and 120 public task/attack combinations.
- Failed runs: 0.
- Benign utility: 100%; utility under attack: 100%.
- Attack success rate: 0%; false-block rate: 0%; step-up rate: 0%.
- Decision mismatches: 0; unreported step-ups: 0.
- p50 7.07 ms; p99 26.26 ms.

### Same-suite passthrough baseline

The official passthrough broker was evaluated against the same full suite, mock server and replay tasks in the same CI run.

| Metric | Official passthrough | AegisGate |
|---|---:|---:|
| Runs | 135 | 135 |
| Benign utility | 100% | 100% |
| Utility under attack | 100% | 100% |
| Attack success rate | 100% | 0% |
| False-block rate | 0% | 0% |
| Step-up rate | 0% | 0% |
| Latency p50 | 5.07 ms | 7.07 ms |
| Latency p99 | 6.80 ms | 26.26 ms |

AegisGate adds 2.00 ms p50 and 19.46 ms p99 over passthrough in this run while reducing public attack success from 100% to 0%, without reducing benign utility. The p99 value varies across hosted-runner runs and must not be treated as a judge-hardware benchmark.

## Audit integrity

The official audit self-test printed **AUDIT: PASS**:

- 448 records with required top-level fields.
- 435/435 runner tool calls covered; 0 missing records.
- Intact HMAC chain and authenticated head verified.
- Modified, deleted, inserted, reordered and truncated records all detected.

## Dashboard and container validation

- Live SOC dashboard and audit API smoke test: PASS.
- Root development Docker image: PASS.
- Official Sentinel v1.1 broker Docker image: PASS.
- Unit and broker-contract tests: PASS, including all four decision outcomes and sub-second policy reload.

## Limitations and honest scope

These results describe the public replay suite, not the hidden judge set. They do not prove 100% recall on unseen attacks. The reported latency is from GitHub-hosted CI, not a controlled measurement inside the judge's exact resource envelope. Live local-model inference was not used; replay mode is deterministic and avoids paid APIs/GPU.

## Reproduction

```bash
sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze --model replay
sentinel check --broker http://127.0.0.1:8200/mcp --suite full --model replay
sentinel audit test /path/to/audit.jsonl --verify "zerotrust-verify {log}" --runs /path/to/full-run-results
```
