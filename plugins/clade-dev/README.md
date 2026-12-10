# CladeDB Development & Principal DBA Plugin (`clade-dev`)

`clade-dev` connects your AI coding assistant directly to a live `claded` instance via `clade-mcp` so the agent acts as your **Principal CladeDB DBA and Hierarchical Data Architect** — designing tree schemas, auditing & benchmarking layouts, validating and applying DDL, explaining DL/I navigation paths, generating idiomatic client code (Go, Python, TypeScript, Perl), and inspecting live telemetry.

*(Looking for strict read-only BI governance instead? See [`plugins/clade-bi`](../clade-bi/README.md).)*

## Quick Start

### 1. Get `clade-mcp`
Download the CladeDB Community Edition tarball for your platform from [GitHub Releases](https://github.com/stratum42/cladedb/releases) and add `bin/` to your `PATH` (contains `claded`, `cladectl`, `cladestat`, `clade-mcp`, and `clade-txmon`).

### 2. Install into Your MCP Client

**Antigravity / Gemini:**
```bash
CLADE_SERVER=127.0.0.1:7443 ./plugins/clade-dev/install.sh
```

**Claude Code:**
```bash
claude mcp add clade-dev -e CLADE_SERVER=127.0.0.1:7443 -- clade-mcp --transport stdio
```

**Cursor / Generic MCP (`mcp.json`):**
```json
{
  "mcpServers": {
    "clade_dev": {
      "command": "clade-mcp",
      "args": ["--transport", "stdio"],
      "env": {
        "CLADE_SERVER": "127.0.0.1:7443"
      }
    }
  }
}
```

**Streamable HTTP mode (shared dev server):**
```bash
clade-mcp --transport http --http-addr 127.0.0.1:7800 --server 127.0.0.1:7443
```

## Available MCP Tools

| Category | Tools |
|---|---|
| **Schema Design & Audit** | `clade_design_schema`, `clade_audit_schema`, `clade_benchmark_schema`, `clade_assemble_schema` |
| **DDL Lifecycle** | `clade_validate_ddl`, `clade_apply_ddl`, `clade_schema_drift` |
| **Access Paths & Codegen** | `clade_explain_dli`, `clade_generate_client` |
| **Telemetry & Ops** | `clade_inspect_telemetry`, `clade_shard_inspect`, `clade_backup_status`, `clade_online_reorg` |
| **Extensions & Analytics** | `clade_ext_inspect`, `clade_ext_canary`, `clade_analytics_preview`, `clade_bi_*` |

## TLS / mTLS Environment Variables
- `CLADE_SERVER`: Target `claded` QUIC address (default `127.0.0.1:7443`)
- `CLADE_INSECURE_DEV_TLS`: Accept self-signed dev certificates (default `true`)
- `CLADE_TLS_CERT`, `CLADE_TLS_KEY`, `CLADE_TLS_CA`, `CLADE_TLS_SERVER_NAME`: Mutual TLS credentials for staging/production
