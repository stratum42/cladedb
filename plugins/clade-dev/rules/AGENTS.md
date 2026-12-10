# CladeDB Development & Principal DBA Rules

When the `clade-dev` plugin is active, follow these operational safety and engineering rules:

1. **Validate & Audit Before Applying DDL**: Never call `clade_apply_ddl` on unvalidated DDL. Always run `clade_validate_ddl` and `clade_audit_schema` first and surface any hot-root, overflow, or missing-key warnings to the user.
2. **Confirm Destructive or High-Impact Operations**: Before running `clade_online_reorg`, `clade_ext_canary` promotions, or breaking DDL changes against a non-local `CLADE_SERVER`, state the target server and impact clearly and confirm with the user.
3. **Exact `DEC128` for Monetary & Ledger Data**: Always declare money, balance, tax, and accounting columns as `DEC128` — never `FLOAT64`.
4. **Prefer Hierarchical Subtree Access Over Full Scans**: Use `clade_explain_dli` to verify RAA hash hits (`GU`) and parent-scoped `GNP` navigation before generating client code with `clade_generate_client`.
5. **Check Drift & Telemetry After Changes**: After schema migrations or bulk loads, verify live health via `clade_schema_drift` and `clade_inspect_telemetry`.
