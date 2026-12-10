---
name: clade-dev
description: CladeDB Development and Principal DBA playbook for hierarchical schema design, auditing, benchmarking, DDL validation & application, DL/I access-path explanation, Go/Python/TypeScript/Perl client generation, and live operational diagnostics via clade-mcp.
---

# CladeDB Development & Principal DBA Playbook

Use this workflow whenever designing, migrating, debugging, or generating client code against a live CladeDB instance through the `clade_dev` MCP server.

## 1. Design → Audit → Benchmark → Apply (Schema Lifecycle)
1. **Design**: Call `clade_design_schema` (or `clade_assemble_schema` when composing multiple domain fragments) to produce a clean hierarchical segment tree with co-located parent/child segments and exact `DEC128` monetary fields.
2. **Validate**: Call `clade_validate_ddl` to verify syntax, key widths, parent/child hierarchy, and `VIEW` / `PROCOPT` rules.
3. **Audit**: Call `clade_audit_schema` to catch hot roots, excessive child fanout, missing secondary indexes, or page-overflow risks.
4. **Benchmark (optional for hot paths)**: Call `clade_benchmark_schema` to measure projected page density, RAA hit ratio, and write/read throughput before rollout.
5. **Apply**: Once validated and audited, apply with `clade_apply_ddl`.

## 2. Explain Access Paths & Generate Idiomatic Clients
1. **Explain DL/I**: Call `clade_explain_dli` with the target segment path and SSA predicates to confirm direct `GU` (RAA/index) + `GNP` subtree traversal with minimal overflow hops.
2. **Generate Client Code**: Call `clade_generate_client` for Go (`pkg/clade`), Python, TypeScript, or Perl (`DBD::Clade`) so the developer learns by concrete, typed, runnable examples rather than an opaque ORM.

## 3. Live Operational Diagnostics & Maintenance
- **Telemetry**: `clade_inspect_telemetry` (buffer pool hit rate, commit LSN/seq, overflow rate, QUIC transport stats).
- **Schema Drift**: `clade_schema_drift` (compare declared DDL against live catalog).
- **Shards & Backups**: `clade_shard_inspect`, `clade_backup_status`.
- **Extensions**: `clade_ext_inspect`, `clade_ext_canary` (staged rollout of CladeDB extensions).
- **Online Reorg**: `clade_online_reorg` when overflow hops rise and physical subtree clustering should be restored online.
- **Read-Only Analytics Preview**: `clade_analytics_preview` and `clade_bi_*` (`clade_bi_discover`, `clade_bi_query`, `clade_bi_timeseries`, `clade_bi_anomaly_detect`, `clade_bi_drilldown`).
