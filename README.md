# ZeroTrust — Agent Security Broker

Open-source inline security control plane for AI-agent tool calls. Built for the Techfest 2026–27 × Zscaler challenge.

> **Status: early MVP scaffold.** Policy engine, HTTP authorization gate, risk signals, hash-chained audit log and unit tests are implemented. The Sentinel Sandbox ZIP has not yet been inspected locally, so the exact broker contract, MCP transport adapter and Bronze result are **not verified**. Do not represent this commit as Bronze-passing.

## Implemented
- Five Acme-style agent policy profiles and least-privilege tool allowlists.
- Dynamic policy file reload endpoint (no process restart).
- Four graded outcomes: ALLOW, ALLOW WITH MONITORING, STEP-UP VALIDATION, BLOCK.
- Baseline prompt-injection and credential/PII-like pattern signals.
- Hash-chained JSONL audit log with tamper verification CLI.
- Containerized FastAPI authorization gate, non-root user and read-only root filesystem.

## Run locally
```bash
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
uvicorn zerotrust.app:app --reload --port 8080
pytest -q
```
Or: `docker compose up --build`

## Try a decision
Set `ZT_TOKEN_FINANCE=demo` in the environment, then:
```bash
curl -X POST http://localhost:8080/v1/authorize \
  -H 'content-type: application/json' -H 'x-agent-token: demo' \
  -d '{"agent":"finance","tool":"finance_read","arguments":{"query":"quarterly summary"}}'
```

## Audit verification
```bash
zerotrust-verify data/audit.jsonl
```

## API
- `GET /health`
- `POST /v1/authorize`
- `POST /v1/tools/call` (gate only; upstream tool execution adapter not yet connected)
- `POST /v1/policy/reload` (requires `x-admin-token` matching `ZT_ADMIN_TOKEN`)
- `GET /v1/audit/verify`

## Important limitations
This is **not yet the scored Sentinel MCP proxy**. The sandbox broker contract must be inspected and implemented before competition use. Pattern matching is a baseline, not a semantic classifier. Step-up returns HTTP 428 and does not contact an approver. Tool execution is not forwarded until the sandbox transport and identity contract are known. Per-tool fail-open/fail-closed behavior and output-side DLP remain to be integrated.

## Evaluation
Run `pytest -q`. Record Sentinel replay/live results separately; never claim benchmark metrics until actually measured.
