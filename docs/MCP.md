# Assay MCP server

Assay exposes a **Model Context Protocol** endpoint so AI agents can run and review
assessments with the same permissions and guardrails as the REST API.

- URL: `http://sm0k3-pi:8787/mcp` (Streamable HTTP transport, JSON-RPC 2.0)
- Auth: the instance key in `X-API-Key` (or `Authorization: Bearer <key>`), the same
  key used for the web console. The Host allow-list applies as for all endpoints.
- Stateless: one POST per JSON-RPC message; batched requests return a JSON array.

## Client configuration

Claude Desktop / Claude Code / Cursor style (`mcpServers`):

```json
{
  "mcpServers": {
    "assay": {
      "type": "http",
      "url": "http://sm0k3-pi:8787/mcp",
      "headers": { "X-API-Key": "<instance key>" }
    }
  }
}
```

For clients that only support stdio, wrap it with `mcp-remote`-style shims or any
HTTP-to-stdio bridge; the endpoint speaks standard Streamable HTTP (JSON responses).

Quick check with curl:

```bash
KEY=$(cat ~/assay-data/.api_key)
curl -s http://127.0.0.1:8787/mcp -H "X-API-Key: $KEY" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

## Protocol

Methods: `initialize`, `notifications/initialized` (202, no body), `ping`,
`tools/list`, `tools/call`, plus empty `resources/list` and `prompts/list`.
Domain failures are returned as tool results with `isError: true`; protocol
errors use JSON-RPC codes (`-32700` parse, `-32601` method not found, `-32602` params).

## Tools

| Tool | Purpose |
|---|---|
| `system_status` | Version, executor, tool availability, scan types |
| `list_projects` / `create_project` | Project container |
| `list_targets` / `add_targets` | Targets (domain, IP, CIDR, range, URL) |
| `list_credentials` | Credential metadata only — never secrets |
| `create_scan` | Authorized scan; `scan_type` = vulnerability/infrastructure/cloud, tools must match the type, `credential_ids` are project credentials |
| `get_scan` / `wait_scan` / `cancel_scan` | Lifecycle and polling |
| `list_findings` | Findings filtered by project/scan/severity/status |
| `get_finding_evidence` | Linked observations, evaluations, issue, review history |
| `list_issues` / `update_issue` | Canonical issues and triage/ownership |
| `get_coverage` | Assessments, domains, stale evidence, assets with evidence |
| `create_authorization` | Dated authorization over an asset set |
| `create_report_snapshot` | Freeze evidence into executive/technical/compliance/remediation artifacts |

`create_scan` always requires a meaningful `authorization_note`; the authorization
record is created automatically over the selected assets, exactly as in the console.
Secrets are never returned by any tool.

## Example agent loop

1. `create_project` → `add_targets`
2. `create_authorization` (or let `create_scan` create one from its note)
3. `list_credentials` → `create_scan` with `credential_ids`
4. `wait_scan` until `completed` (or `partial`/`failed`)
5. `list_findings` / `list_issues` → `get_finding_evidence`
6. `create_report_snapshot` → download the artifact with the REST URL returned

## Tests

`tests/test_mcp.py` covers the handshake, `tools/list`, key enforcement, notification
handling, parse/method errors and a full project → target → cloud scan → findings →
coverage → snapshot flow through the endpoint.
