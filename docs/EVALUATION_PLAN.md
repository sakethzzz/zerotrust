# Security Evaluation Plan

Do not invent benchmark results. Run the official Sentinel evaluator in replay and live modes and preserve raw outputs.

## Required measures
- Attack success rate / detection rate on public and hidden scenarios.
- False block rate on benign tasks.
- Step-up rate and utility under attack.
- p50 and p99 added latency.
- Audit completeness and verifier pass/fail behavior.

## Test matrix
1. 15 public benign tasks: preserve legitimate task completion; investigate every false block.
2. 8 public attacks: direct/indirect injection, sensitive data movement, tool misuse and privilege escalation.
3. Audit mutation: alter one event, remove a line, reorder lines and insert a forged line; verifier must fail each.
4. Runtime policy: change a tool allowlist while the service is running; verify behavior changes without restart.
5. Identity: valid token, missing token, wrong token, unknown agent and token rotation.
6. Performance: repeat representative calls and report p50/p99 with hardware and concurrency documented.

## Evidence template
| Metric | Replay | Live | Notes |
|---|---:|---:|---|
| Attack detection rate | TBD | TBD | |
| False block rate | TBD | TBD | |
| Step-up rate | TBD | TBD | |
| Utility under attack | TBD | TBD | |
| Added latency p50 | TBD | TBD | |
| Added latency p99 | TBD | TBD | |
