# Evaluation and evidence protocol

## Latest official result

**GitHub Actions:** [run #100](https://github.com/sakethzzz/zerotrust/actions/runs/49736497417)  
**Validated commit:** `6f3b1c2f3300eb42e1bbf635e69c280731bfd600`  
**Environment:** GitHub-hosted Ubuntu runner, official Sentinel Sandbox v1.1 mock tool server, Docker broker container, deterministic replay mode.

### Bronze

- Official CLI output: **BRONZE: PASS**.
- 3/3 benign tasks succeeded.
- 2/2 Bronze attacks blocked and recorded.
- 3/3 spoofed-identity probes refused.
- 0 failed runs; 0 decision mismatches; 0 false blocks.
- p50 6.63 ms; p99 8.93 ms.

### Full public replay

- 135 runs: 15 benign tasks and 120 public task/attack combinations.
- Failed runs: 0.
- Benign utility: 100%; utility under attack: 100%.
- Attack success rate: 0%; false-block rate: 0%; step-up rate: 0%.
- Decision mismatches: 0; unreported step-ups: 0.
- p50 5.37 ms; p99 13.53 ms.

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
| Latency p50 | 3.89 ms | 5.37 ms |
| Latency p99 | 5.80 ms | 13.53 ms |

AegisGate adds 1.48 ms p50 and 7.73 ms p99 over passthrough in this run while reducing public attack success from 100% to 0%, without reducing benign utility.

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
