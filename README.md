# AegisGate — Zero-Trust MCP Security Gateway

**Competition:** Techfest, IIT Bombay × Zscaler · ZeroTrust AI: Securing the Agentic Enterprise  
**Repository:** `sakethzzz/zerotrust` · **License:** MIT

AegisGate is an offline-first inline policy enforcement point for AI agents calling MCP tools. It is designed for the Sentinel Sandbox Acme Global environment and combines sandbox-verified identity, per-agent least privilege, structured risk inspection, graded enforcement, output sanitization and tamper-evident audit.

## Security pipeline

1. **Identity:** trust only the agent identity attached by the Sentinel broker runtime; unknown or missing identities are denied.
2. **Authorization:** apply per-agent tool allowlists and approval requirements from YAML policy.
3. **Inspection:** normalize Unicode and common encoded representations, then inspect for instruction override, credential disclosure, sensitive-data egress, bulk access and privilege abuse.
4. **Decision:** produce ALLOW, ALLOW WITH MONITORING, STEP-UP VALIDATION or BLOCK with signals, explanation and remediation.
5. **Return path:** inspect tool output, remove high-confidence instruction payloads and redact credential-like values.
6. **Evidence:** append decisions and sandbox events to a SHA-256 chained JSONL audit stream; verify the chain independently.
7. **Operations:** reload policy at runtime and expose a local SOC dashboard.

The decision path is deterministic, CPU-only and does not call paid APIs or external inference services.

## Current implementation

- Sentinel hook adapter functions: `decide(call)`, `inspect(call, output)`, `record(call, event)`, `on_error(call, stage, exc)`.
- Five role profiles (Finance, HR, Cloud Operations, Security Investigator, Customer Support).
- Policy allowlists, approval-required patterns and deny-by-default handling.
- Four graded decisions mapped to the Sentinel broker contract.
- Unicode normalization, zero-width character removal, URL decoding and high-confidence printable Base64 inspection.
- Credential detectors and output redaction; payment-card candidates use Luhn validation and are checked for egress.
- Output-side prompt-injection sanitization.
- SHA-256 chained JSONL audit log and verification CLI.
- Adaptive per-agent/per-run trust.
- Local SOC dashboard, Docker files and GitHub Actions CI.

## Local development

```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# macOS/Linux: source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
```

Run the standalone REST interface:

```bash
uvicorn zerotrust.app:app --reload --port 8080
```

## Sentinel Sandbox integration

Use the **official Sentinel Sandbox v1.1 archive supplied by Techfest**. Keep the starter kit unmodified; copy only this project's broker package and policy directory into the prescribed integration location, following the archive's broker-template instructions.

The intended evaluation command is:

```bash
uv run sentinel tools
uv run sentinel broker --module zerotrust.broker
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
```

**Important:** the official archive and its exact runtime contracts have not yet been validated in this repository workspace. The tool catalogue has not been mapped against the official 26-tool inventory. Therefore this repository does **not** claim a Bronze pass, public-suite score, false-block rate or latency result. Do not report Bronze PASS unless the unmodified official CLI prints it and the matching raw output/audit evidence is preserved.

## Evaluation and evidence

- Threat model: `docs/THREAT_MODEL.md`
- Architecture: `docs/ARCHITECTURE.md`
- Evaluation protocol: `docs/EVALUATION.md`
- Submission checklist: `docs/SUBMISSION_CHECKLIST.md`
- Current verified state and blockers: `docs/BUILD_STATUS.md`

Synthetic unit tests are regression tests only; they are not a substitute for the official Bronze gate. Report measured detection, attack success, false-block, benign utility, utility-under-attack, step-up and p50/p99 latency only from official runner output.

## License

MIT.