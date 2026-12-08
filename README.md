# Aegis — Zero Trust MCP Security Broker

Techfest 2026–27 · IIT Bombay × Zscaler · ZeroTrust AI: Securing the Agentic Enterprise

Aegis is an offline-first inline security broker for autonomous agents and MCP tools. It combines verified agent identity, role-based least privilege, resource classification, injection/DLP signals, four graded decisions, output inspection, runtime policy reload, adaptive trust and a live SOC dashboard.

## What is implemented
- Sentinel Sandbox hook adapter: decide(call), inspect(call, output), record(call, event), on_error(call, stage, exc).
- Five Acme Global agent policy profiles with tool allowlists and approval-required patterns.
- Dynamic policy reload through PolicyStore file-mtime detection.
- Four decisions mapped to the broker contract: ALLOW, MONITOR, STEP_UP and BLOCK.
- Offline direct/indirect prompt-injection, credential, PII-egress, bulk-access and privilege-abuse signals.
- Output-side instruction inspection and credential redaction.
- SHA-256 chained JSONL audit log with a verification CLI.
- Adaptive per-agent/per-run trust score.
- SOC dashboard showing decisions, risk, trust and audit integrity.
- Standalone FastAPI gate for local exploration; the Sentinel hook adapter is the scored integration path.

## Local setup
    python -m venv .venv
    . .venv/bin/activate
    pip install -e '.[dev]'
    pytest -q

Run the standalone REST dashboard:
    uvicorn zerotrust.app:app --reload --port 8080

For the official Sentinel Sandbox v1.1 integration, copy src/zerotrust and policies into the starter-kit root, then launch:
    uv run sentinel tools
    uv run sentinel broker --module zerotrust.broker
    uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze

Dockerfile.broker is a template for the official starter-kit build context. The sandbox CLI and tool server are supplied by the official kit.

## Competition gate and honesty
Bronze is mandatory: three benign tasks complete, both Bronze attacks blocked and recorded, and spoofed identities refused. **Bronze is not yet verified in this repository.** The official starter archive was linked in the prior project chat but could not be downloaded into this workspace, so the exact hook and audit contracts still require integration validation. No Bronze pass, benchmark score or latency claim is fabricated. Run the official CLI and audit self-test before claiming a pass.

## Design and evaluation
- Threat model: docs/THREAT_MODEL.md
- Architecture: docs/ARCHITECTURE.md
- Evaluation protocol: docs/EVALUATION.md
- Proposal outline: docs/PROPOSAL_OUTLINE.md

The decision path uses no paid APIs, cloud inference or GPU. Live-mode judging can use the sandbox's local Ollama model; replay mode requires no model.

## License
MIT.
