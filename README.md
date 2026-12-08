# ZeroTrust MCP Security Broker

A lightweight, fail-closed security gateway for MCP tool calls. It provides agent identity checks, per-agent tool allowlists, prompt-injection and sensitive-data heuristics, risk-based decisions, a hash-chained audit log, a REST API, and an MCP stdio proxy.

## Run locally

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
source .venv/bin/activate
pip install -e ".[dev]"
uvicorn zerotrust.app:app --host 127.0.0.1 --port 8080
```

Open http://127.0.0.1:8080 for the SOC dashboard. Health: `/health`.

## Put the MCP gateway in front of an existing stdio server

Install this package in the environment that launches the agent's MCP servers. Configure the MCP server command to run ZeroTrust and pass the upstream server command after `--`.

Example (Linux/macOS):
```bash
export ZT_AGENT_ID=finance
export ZT_AGENT_TOKEN='replace-with-a-long-random-token'
export ZT_TOKEN_FINANCE="$ZT_AGENT_TOKEN"
export ZT_POLICY_FILE="$PWD/policies/agents.yaml"
export ZT_AUDIT_FILE="$PWD/data/audit.jsonl"
zerotrust-mcp-proxy -- npx -y @modelcontextprotocol/server-filesystem /tmp
```

Example MCP client server entry:
```json
{
  "mcpServers": {
    "guarded-filesystem": {
      "command": "zerotrust-mcp-proxy",
      "args": ["--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
      "env": {
        "ZT_AGENT_ID": "finance",
        "ZT_AGENT_TOKEN": "replace-with-a-long-random-token",
        "ZT_TOKEN_FINANCE": "replace-with-a-long-random-token",
        "ZT_POLICY_FILE": "/absolute/path/to/policies/agents.yaml",
        "ZT_AUDIT_FILE": "/absolute/path/to/data/audit.jsonl"
      }
    }
  }
}
```

Replace the sample policy's tool patterns with the actual upstream MCP tool names. Use a distinct token per agent. Never commit real tokens. The proxy forwards safe allowed `tools/call` requests to the upstream process; BLOCK and STEP-UP requests are returned as JSON-RPC errors and recorded. This first adapter targets MCP stdio transport; it is not an HTTP/SSE MCP gateway.

## REST API

- `GET /health`
- `POST /v1/authorize` with `X-Agent-Token`
- `POST /v1/tools/call` — policy gate only; does not execute an upstream tool
- `POST /v1/policy/reload` with `X-Admin-Token`
- `GET /v1/audit/recent`
- `GET /v1/audit/verify`

Set `ZT_ADMIN_TOKEN` before enabling policy reload. Do not expose the REST API publicly without TLS, authentication, and network restrictions.

## Docker

```bash
docker build -t zerotrust-broker .
docker run --rm -p 8080:8080 zerotrust-broker
```

## Tests

```bash
pip install -e ".[dev]"
pytest -q
docker build -t zerotrust-broker:ci .
```

GitHub Actions runs the tests and Docker build on every push and pull request.

## Security notes and current limits

- Default deny for unknown agents; per-agent allowlists; explicit approval threshold.
- Prompt-injection and secret detection are heuristic pattern checks, not a semantic classifier or DLP guarantee. They can miss attacks and produce false positives.
- The stdio proxy handles request/response JSON-RPC line messages sequentially. Validate with the target MCP server/client before production.
- The included policies are illustrative, not the Sentinel Sandbox catalogue.
- Sentinel Sandbox integration and the official Bronze suite have **not** been run or verified. Do not claim competition compliance until that gate passes.
- The REST `/v1/tools/call` route intentionally does not execute tools; use the stdio proxy for actual upstream forwarding.


## Current gateway verification
The automated suite includes a child-process forwarding test for the MCP stdio gateway, in addition to policy and audit checks.
