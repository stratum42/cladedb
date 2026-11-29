# Translating Your Mental Model: Postgres, MongoDB & DynamoDB to CladeDB

If you already know PostgreSQL, MongoDB, or DynamoDB, you already understand 90% of CladeDB — you just need the physical mapping.

---

## 1. Coming From PostgreSQL

### The Polyglot Postgres Pattern
In a typical high-throughput Postgres app (e.g., Orders or AI Billing):
1. You normalize across 5–6 tables (`tenants`, `workspaces`, `sessions`, `usage_events`, `invoices`).
2. Hot reads scatter across multiple B-trees and random heap pages → you bolt on **Redis** and fight cache invalidation.
3. High write volume causes dead-tuple bloat → you fight **autovacuum** and `VACUUM FULL` stalls.
4. Serverless / microservice connection fan-out forces **PgBouncer**.
5. Live spend/revenue rollups contend with OLTP → you bolt on **Debezium + Kafka + ClickHouse** and reconcile rounding differences at month-end.

### The CladeDB Equivalent
- **1 Dominant Aggregate Tree (`TREE`):** `TENANT` (root) → `WORKSPACE` (hot fixed-cardinality child, placed leftmost) + `USAGE_EVENT` (`STORAGE sdep` sequential append ring, placed rightmost).
- **1-Page Physical Locality:** `GU TENANT*D(tenant_id = 'T001') / WORKSPACE*D` fetches parent + child from **one RAA page** (`OverflowHops=0`) — no JOIN scatter, no Redis read cache.
- **Ephemeral State in `MEMSPACE`:** Live per-minute `DEC128` spend caps and worker leases live in an unlogged hierarchical `memspace` inside the exact same binary and QUIC connection.
- **Zero-ETL Live HTAP:** `ANALYZE SUM(usd_cost) GROUP BY model_name` runs directly on snapshot-isolated live pages with exact 34-digit `DEC128` arithmetic and `ParitySHA256` verification.
- **Zero `VACUUM FULL`:** Online Dual-Side `A<->M` Reorg (`clade_online_reorg`) compacts fragmentation while serving live traffic.

---

## 2. Coming From MongoDB

### Where MongoDB Hurts at Scale
- Embedding children into one BSON document gives single-read speed — until frequent child updates rewrite multi-kilobyte BSON documents on WiredTiger, unbounded arrays blow past document size limits, multi-document ACID transactions bottleneck, and live aggregations starve OLTP.

### How CladeDB Fixes It
- **Addressable Physical Segments:** Parent and children share **one physical 16 KiB / 64 KiB RAA page**, yet every child segment is independently typed, addressable, locked, and updated (`ISRT`/`REPL`/`DLET`) without rewriting the whole aggregate.
- **Bounded RAA + Append Rings:** Hot fixed-cardinality children stay on the RAA page; unbounded append-only streams go into **`DEDB STORAGE sdep`** contiguous rings; large binary blobs go into **`sbspace` (`SBLOB`)** as 24-byte inline handles.
- **Exact Money & Hardware Parity:** Native IEEE 754-2008 `DEC128` throughout OLTP, `MEMSPACE` counters, and GPU/SIMD HTAP pushdowns.

---

## 3. Coming From DynamoDB Single-Table Design

### The DynamoDB Trade-Off
DynamoDB single-table design proves that physical co-location by aggregate key delivers predictable single-digit millisecond latency — but forces humans to overload string keys (`PK=TENANT#42`, `SK=WS#01#INV#2026-11`), limits secondary access paths, and lacks live analytical rollups and strict multi-item ACID.

### How CladeDB Elevates It
- **Real Typed Multi-Level Trees:** No string-concatenated `PK`/`SK` hacks — declare clean typed segments (`FIXED`, `DEC128`, `INT64`, `TIMESTAMP`, `UUID`, `SBLOB`) with real parent-child navigation (`*D` path calls, `GNP` scoped within parent, `*L` latest twin).
- **Cross-Tree `LINK`s & Secondary Indexes:** Model independent reference entities cleanly with 16-byte inline `LINK` pointers (`FOLLOW LINK`, `ON DELETE RESTRICT`) instead of duplicating data across items.
- **Principal-DBA `clade-mcp`:** Instead of hand-crafting access tables on whiteboards, let your coding agent run `clade_design_schema` → `clade_audit_schema` (enforcing all 8 classical physical laws) → `clade_benchmark_schema` (proving `PagesRead=1, OverflowHops=0` empirically) → `clade_generate_client`.
