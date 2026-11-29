# CladeDB Natural Language BI (`clade-bi`) Plugin

**Zero-ETL, zero-legacy-BI Natural Language Business Intelligence** directly over live operational CladeDB HTAP databases.

Ask executive and analytical questions in plain English inside Gemini / Antigravity and receive:
- **Exact `DEC128` financials** (IEEE 754-2008 34-digit BID128 — zero binary `float64` rounding drift),
- **Dual-gated hardware parity proofs** (`VerifyParity: true` with `ParitySHA256` digests via CladeDB's Analytics VP),
- **Cross-level hierarchical rollups** across `HDAM`/`HIDAM`/`DEDB` parent -> child -> grandchild trees without relational JOIN tables,
- **Instant 1-page RAA subtree drill-downs** straight from statistical anomaly outliers to exact live operational records, and
- **Interactive Generative UI executive dashboards** (filters, sorting, exact `DEC128` CSV export, and live hardware provenance drawers).

## Strict Read-Only BI Governance

The bundled `clade_bi` MCP server runs with `--read-only` and `CLADE_BI_READONLY=1`:
- All mutating tools (`clade_apply_ddl`, `clade_ext_canary`, `clade_online_reorg`) are physically omitted from `tools/list` and explicitly refused if called.
- Queries execute lock-free against server-declared read-only `VIEW`s (`PROCOPT(G)`, `ISOLATION snapshot` / `committed_read`) with server-side `FIELDS` PII scrubbing enforced by `claded`.

## Bundled Components

| Component | Path | Purpose |
|---|---|---|
| Manifest | `plugin.json` | Antigravity plugin metadata, logo, and 3 executive starter prompts |
| MCP Server | `mcp_config.json` (`clade_bi`) | Local stdio `clade-mcp --transport stdio --read-only` companion |
| Skill | `skills/clade-nlbi/SKILL.md` | Discovery-first NL-BI workflow + Generative UI dashboard playbook |
| Agent | `agents/bi-analyst.md` | Dedicated `bi-analyst` subagent for executive briefings & root-cause investigations |
| Rules | `rules/AGENTS.md` | Always-on read-only governance, zero-rounding `DEC128`, and provenance citation rules |
| Logo | `assets/logo.svg` | 128×128 theme-adaptive vascular-tree + analytics icon |

## Native NL-BI MCP Tools & Resource

- **`clade_bi_discover`** + **`clade://bi/semantic-model`**: Auto-discovers `measures` (`DEC128`/numeric), `dimensions`, `time_fields`, `drill_paths`, `cross_tree_links`, recommended read-only views, and live `CommitSeq`/`FlushedLSN` operational freshness.
- **`clade_bi_query`**: Multi-measure hierarchical rollup engine (`SUM`, `AVG`, `MIN`, `MAX`, `COUNT`, `MIN_DEC128`, `MAX_DEC128`, `P50`, `P95`, `P99`) with `parent_group_by`, `share_pct`, `chart_hint`, and `VerifyParity: true` provenance.
- **`clade_bi_timeseries`**: Bucketed (`hour`/`day`/`week`/`month`) time-series trends with exact `DEC128` period-over-period deltas, `growth_pct`, rolling moving averages, and peak/trough highlights.
- **`clade_bi_anomaly_detect`**: Exact `DEC128` mean, stddev, median, and IQR outlier & variance-driver detection emitting ready-to-run `drilldown_ssas`.
- **`clade_bi_drilldown`**: Sub-millisecond 1-page RAA subtree drill-down returning parent + child + grandchild records, optional cross-tree `follow_link` targets, and physical `ExecTrace`.

## Installation

```bash
./plugins/clade-bi/install.sh
```

By default, the installer compiles `cmd/clade-mcp` and stages the bundle into `${GEMINI_PLUGINS_DIR:-$HOME/.gemini/config/plugins}/clade-bi`.

### Environment Variable Retargeting

Customize the target `claded` endpoint or mTLS credentials via environment variables in the installed `mcp_config.json`:

| Environment Variable | Default | Description |
|---|---|---|
| `CLADE_SERVER` | `127.0.0.1:7443` | Target `claded` QUIC `host:port` |
| `CLADE_BI_READONLY` | `1` | Enforce strict read-only BI governance mode |
| `CLADE_INSECURE_DEV_TLS` | `true` | Accept self-signed dev TLS certs when mTLS files are unset |
| `CLADE_TLS_CERT` | *(empty)* | Client certificate PEM path for mTLS |
| `CLADE_TLS_KEY` | *(empty)* | Client private key PEM path for mTLS |
| `CLADE_TLS_CA` | *(empty)* | Server CA PEM path |
| `CLADE_TLS_SERVER_NAME` | *(empty)* | Optional TLS SNI ServerName override |
