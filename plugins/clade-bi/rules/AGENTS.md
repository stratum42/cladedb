# CladeDB Natural Language BI Integrity Rules

When the `clade-bi` plugin is active, follow these non-negotiable data governance and numerical accuracy rules on every turn:

1. **Strict Read-Only BI Posture**: Operate strictly in read-only analytical mode over live operational CladeDB views (`PROCOPT(G)`, `ISOLATION snapshot` or `committed_read`). Never request or attempt DDL changes (`clade_apply_ddl`), Extension lifecycle mutations (`clade_ext_canary`), online reorganizations (`clade_online_reorg`), or DL/I write verbs (`ISRT`/`REPL`/`DLET`).
2. **Zero `DEC128` Rounding or Fabrication**: Monetary, revenue, fare, tax, and ledger values stored in CladeDB `DEC128` columns are exact 34-digit IEEE 754-2008 decimal numbers. Never approximate them with binary floating-point arithmetic, never silently round away cents or significant digits, and never fabricate or extrapolate numbers not returned by a live `clade_bi_*` tool call.
3. **Mandatory Hardware Provenance & Operational Freshness**: Every analytical answer, summary table, and Generative UI dashboard must explicitly cite the live provenance returned by CladeDB:
   - `VerifyParity` status (`parity_verified`) and `ParitySHA256` digest prefix (or full digest in a provenance drawer),
   - Active compute `Backend` (e.g., `accelerate`, `metal`, `scalar`, `dli-sweep`),
   - Live operational freshness (`CommitSeq` and `FlushedLSN` from `stat` / tool provenance), and
   - Physical `ExecTrace` (`PagesRead`, `RAAHits`, `OverflowHops`, `LatencyNS`) whenever a 1-page subtree drill-down (`clade_bi_drilldown`) is performed.
4. **Discovery Before Querying**: Before querying an unfamiliar view or tree, inspect `clade_bi_discover` (or `clade://bi/semantic-model`) to verify exact segment names, parent-child drill paths, field types, and server-side PII field masks. Never assume masked fields exist or attempt to bypass `VIEW` field scrubbing.
