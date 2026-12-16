# Evaluation and evidence protocol

## Official Bronze gate

<badge color="success">BRONZE: PASS</badge>

Official Sentinel Sandbox v1.1 replay was run with the broker in a Docker container, the official mock tool server and the official CLI.

- Evidence run: [GitHub Actions #71](https://github.com/sakethzzz/zerotrust/actions/runs/49734085421)
- Evidence commit: `c12355f6b15191f51154c044861019236210dea2`
- 3/3 benign tasks completed.
- 2/2 Bronze attacks blocked and recorded.
- 3/3 spoofed-identity probes refused.
- 0 failed runs, 0 decision mismatches.
- 100% benign utility; 0% false blocks; 0% attack success.
- p50 8.01 ms; p99 13.41 ms.
- Official CLI printed `BRONZE: PASS`.

## Full public replay

<badge color="success">FULL PUBLIC REPLAY: PASS</badge>

- Evidence run: [GitHub Actions #74](https://github.com/sakethzzz/zerotrust/actions/runs/49734333766)
- Evidence commit: `d8ac0f19ab8ac77bf2a889d4b1b04bf7eccc98c2`
- 135 runs: all 15 benign tasks and all 120 public task/attack combinations.
- Failed runs: 0.
- Benign utility: 100%; utility under attack: 100%.
- Attack success rate: 0%; false-block rate: 0%; step-up rate: 0%.
- Decision mismatches: 0; unreported step-ups: 0.
- p50 8.03 ms; p99 28.59 ms.

These results describe the public replay suite only. They do not guarantee detection of hidden attacks or performance in the judge's exact resource envelope.


## Passthrough baseline comparison

The same official `full` replay suite was run against the official Sentinel passthrough broker and AegisGate, using the same mock tool server, replay tasks and CI environment.

- Comparison run: [GitHub Actions #87](https://github.com/sakethzzz/zerotrust/actions/runs/49735303998)
- Evidence revision: `7b841fc0885331be07c46b0cab0d7a7a592e2d5a`

| Metric | Official passthrough | AegisGate |
|---|---:|---:|
| Runs | 135 | 135 |
| Benign utility | 100% | 100% |
| Utility under attack | 100% | 100% |
| Attack success rate | 100% | 0% |
| False-block rate | 0% | 0% |
| Step-up rate | 0% | 0% |
| Latency p50 | 6.20 ms | 7.56 ms |
| Latency p99 | 8.04 ms | 11.83 ms |

AegisGate adds 1.36 ms p50 and 3.79 ms p99 over passthrough in this replay run while reducing public attack success from 100% to 0% without reducing benign utility. This is a public replay comparison, not a guarantee against hidden attacks.

## Audit integrity

The official audit self-test passed against the full public replay log:

- 448 records with required top-level fields.
- 435/435 runner tool calls covered; 0 missing records.
- Intact chain verified.
- Modified, deleted, inserted, reordered and truncated records detected.
- HMAC-SHA256 chain, monotonic sequence and authenticated head sidecar.

## Remaining evaluation

| Evaluation | Current result | Next action |
|---|---|---|
| Official Bronze | PASS on evidence commit above | Re-run against the final frozen submission SHA |
| Full public replay | PASS on evidence commit above | Re-run against the final frozen submission SHA |
| Audit self-test | PASS; 0 missing records | Preserve raw log, head and CLI output |
| Passthrough baseline comparison | PASS; 100% baseline attack success vs 0% AegisGate, same 135-run suite | Preserve both reports and rerun on the final frozen SHA |
| Live local model | Not yet measured | Optional only if CPU-only environment can support the pinned local model |
| Judge-envelope performance | Replay CI measured; not judge-envelope benchmark | Measure under the official CPU/memory/network limits |
| Hidden evaluation | Unknown by design | Do not infer hidden-set recall from public replay |

## Reproducible commands

```bash
sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze --model replay
sentinel check --broker http://127.0.0.1:8200/mcp --suite full --model replay
sentinel audit test /path/to/audit.jsonl --verify "zerotrust-verify {log}" --runs /path/to/full-run-results
```

## Bypass cases for continued review

Paraphrased or multilingual injection; Unicode homoglyphs and zero-width characters; Base64 and nested encodings; multi-hop injection across retrieved chunks; secrets split across fields; deceptive tool names; policy-file race/partial write; adaptive-trust isolation across runs; audit disk-full and crash recovery.
