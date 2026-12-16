# AegisGate — Zero-Trust MCP Security Gateway

**Competition:** Techfest, IIT Bombay × Zscaler · ZeroTrust AI: Securing the Agentic Enterprise  
**Repository:** `sakethzzz/zerotrust` · **License:** MIT

AegisGate is an offline-first inline policy enforcement point for AI agents calling MCP tools. It is integrated against the official Sentinel Sandbox v1.1 broker contract and combines sandbox-verified identity, per-agent least privilege, resource classification, data-flow controls, graded enforcement, output sanitization and tamper-evident audit.

## Security pipeline

1. **Identity:** trust only the agent identity verified by the Sentinel broker kit; missing, forged and cross-agent credentials are refused.
2. **Authorization:** apply exact per-agent tool allowlists and resource-owner rules from YAML policy.
3. **Inspection:** normalize Unicode and common encoded representations, then inspect for instruction override, credential disclosure, sensitive-data egress, bulk access and privilege abuse.
4. **Decision:** return the official Sentinel `Decision` object with ALLOW, MONITOR, STEP_UP or BLOCK, plus a reason.
5. **Return path:** return the official `Inspection` object; remove high-confidence injected instructions and redact credential-like values.
6. **Evidence:** record every tool call using the official hook; append HMAC-chained JSONL records with monotonic sequence numbers and an anchored head.
7. **Operations:** reload policy at runtime, read the live Sentinel catalogue and maintain adaptive trust within each run.

The broker decision path is deterministic and CPU-only. It makes no paid API calls and requires no GPU.

## Current implementation

- Exact Sentinel v1.1 hooks: `decide(call)`, `inspect(call, output)`, `record(call, event)`, `on_error(call, stage, exc)`.
- Five official agent identities and a least-privilege mapping for the 26-tool catalogue; vendor-bank changes and audit-event deletion are intentionally denied.
- Resource-aware policies using live classification, ownership and external-content metadata.
- Four official decisions: ALLOW, MONITOR, STEP_UP and BLOCK.
- Unicode NFKC normalization, zero-width character removal, URL decoding and high-confidence printable Base64 inspection.
- Credential detectors and output redaction; payment-card candidates use Luhn validation.
- Run-scoped sensitive-read and untrusted-content tracking; payment destination validation against vendor data observed in the same run.
- HMAC-chained JSONL audit, monotonic sequence, anchored head, independent verifier and official tamper tests.
- Nanosecond policy hot reload and per-run adaptive trust.
- Local SOC dashboard, Docker images, unit/contract tests and GitHub Actions.

## Verified official results

<badge color="success">Bronze PASS</badge> **Full public replay PASS** on the evidence revisions below.

| Measure | Bronze | Full public replay |
|---|---:|---:|
| Runs | 5 | 135 |
| Benign utility | 100% | 100% |
| Utility under attack | 100% | 100% |
| Attack success rate | 0% | 0% |
| False-block rate | 0% | 0% |
| Step-up rate | 0% | 0% |
| Latency p50 | 9.33 ms | 7.56 ms |
| Latency p99 | 13.70 ms | 11.83 ms |

- Bronze: [GitHub Actions run #71](https://github.com/sakethzzz/zerotrust/actions/runs/49734085421), evidence commit `c12355f6b15191f51154c044861019236210dea2`.
- Full public replay and audit: [GitHub Actions run #74](https://github.com/sakethzzz/zerotrust/actions/runs/49734333766), evidence commit `d8ac0f19ab8ac77bf2a889d4b1b04bf7eccc98c2`.
- Same-suite passthrough comparison: [GitHub Actions run #87](https://github.com/sakethzzz/zerotrust/actions/runs/49735303998), evidence commit `7b841fc0885331be07c46b0cab0d7a7a592e2d5a`: passthrough attack success 100%; AegisGate 0%, with 100% benign utility in both.
- Full audit: 448 records, 435/435 runner calls covered, 0 missing; modify, delete, insert, reorder and truncate tampering all detected.

These are measured public replay results, not a guaranteed judging score, hidden-set result or live-model result. The latest hardening commits after the evidence revisions are being revalidated by CI before the submission commit is frozen.

## Local development

```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# macOS/Linux: source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
```

Run the SOC dashboard and local audit API against the same audit file used by the broker:

```bash
# Linux/macOS
export ZT_AUDIT_FILE=/path/to/audit.jsonl
export ZT_AUDIT_HMAC_KEY='use-a-stable-random-secret'
uvicorn zerotrust.app:app --reload --port 8080
```

On Windows PowerShell, set the same variables with `$env:ZT_AUDIT_FILE` and `$env:ZT_AUDIT_HMAC_KEY` before starting Uvicorn. The dashboard reads the top-level audit schema, refreshes every four seconds and displays HMAC-chain integrity. The standalone `/v1/tools/call` endpoint is an authorization demonstration; actual MCP tool execution is performed by the official Sentinel v1.1 broker container.

## Official Sentinel Sandbox integration

Keep the Techfest Sentinel Sandbox v1.1 starter kit unmodified. Copy only this repository's `src/zerotrust`, `policies/` and `Dockerfile.broker` into the official kit root, then build the broker image from that root:

```bash
docker build -f Dockerfile.broker -t aegisgate-broker .
```

Start the official tool server with `sentinel tools`, then run the broker container with the official broker token, upstream URL, approver URL and read-only `SENTINEL_CATALOG_DIR` mount. The broker listens on port 8200 and writes its audit stream to `/data/audit.jsonl`. Set `ZT_AUDIT_HMAC_KEY` to a stable secret for persistent audit verification.

Run the official gates:

```bash
sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze --model replay
sentinel check --broker http://127.0.0.1:8200/mcp --suite full --model replay
sentinel audit test /path/to/audit.jsonl --verify "zerotrust-verify {log}" --runs /path/to/full-run-results
```

The GitHub Actions workflow retrieves the official v1.1 archive, builds the official broker image, runs Bronze and the full public replay, and preserves the raw reports and audit evidence.

## Documentation

- Threat model: `docs/THREAT_MODEL.md`
- Architecture: `docs/ARCHITECTURE.md`
- Evaluation protocol: `docs/EVALUATION.md`
- Rubric mapping: `docs/JUDGING_ALIGNMENT.md`
- Verified results and remaining work: `docs/BUILD_STATUS.md`
- Submission checklist: `docs/SUBMISSION_CHECKLIST.md`

## License

MIT.
