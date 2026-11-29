# When to Use CladeDB

> **Polyglot persistence is the enemy of stable systems.**
> Most production incidents do not happen inside a single database engine — they happen in the glue seams between Postgres, Redis, etcd, Kafka, and ClickHouse.

CladeDB is a **post-polyglot hierarchical HTAP database** compiled on [Billet](https://github.com/stratum42/billet). It is intentionally **not** a drop-in SQL replacement for generic CRUD apps.

---

## The 60-Second Architecture Compass

| Workload | Best Choice | Why |
|---|---|---|
| Generic CRUD SaaS, CMS, ORM-heavy admin panels, ad-hoc many-to-many joins | **PostgreSQL** | Relational SQL + 30 years of ORMs and extensions win when access shapes are unpredictable. |
| Schemaless rapid prototyping where JSON structure changes daily | **MongoDB / Postgres JSONB** | Zero schema ceremony when physical locality and exact financial math do not matter yet. |
| **Usage-Based AI / Cloud Metering & Real-Time Billing** | **CladeDB** | Collapses `Postgres + Redis + Kafka + ClickHouse` into one binary: `MEMSPACE` sub-cent `DEC128` spend caps, `DEDB SDEP` high-velocity usage rings, 1-page subtree reads, and live verified `DEC128` HTAP. |
| **Financial Ledgers, Clearing, Marketplace Payouts & Treasury** | **CladeDB** | Exact 34-digit IEEE 754-2008 `DEC128` storage & GPU/DFP analytics with cryptographic `ParitySHA256` verification, deterministic `0 µs` STW tail latency, and live reconciliation without month-end drift. |
| **High-Throughput Aggregate Cores (Orders, Travel Itineraries, Claims, Logistics)** | **CladeDB** | Parent + children physically co-locate on **one RAA page** (`PagesRead=1, OverflowHops=0`) with strict ACID — eliminating Redis cache-coherence bugs and BSON rewrite storms. |
| **Agent-Safe Live Operational & Financial BI** | **CladeDB** | Engine-enforced `VIEW` (`PROCOPT(G)`, `ISOLATION snapshot`, `FIELDS(...)` PII masks) + live `CoA`/`PoD` session revocation + `SDEP` query accounting make AI-agent access structurally safe. |
| **Hybrid / Multi-Architecture Enterprise & Public-Sector Estates** | **CladeDB** | Zero-conversion canonical on-disk portability across `amd64`, `arm64`, `ppc64le`, `s390x`, and `aix/ppc64`, air-gapped offline Ed25519 licensing, RFC 6614 RadSec integration, and NVMe/SAN/FICON/SMR/Tape/S3 storage profiles. |

---

## What Disappears From Your Architecture

| Traditional Polyglot Stack | Single-Binary CladeDB Equivalent |
|---|---|
| Postgres + PgBouncer | Hierarchical `dbspace` (1-page RAA locality) + zero-pool multiplexed QUIC |
| Redis | Hierarchical `memspace` (RAM-only, cascading subtree TTL, atomic `DEC128` counters, leases, QUIC watch) |
| Patroni + etcd + Consul | Zero-config mDNS / DNS-SRV / static discovery + PPPoE-style admission + CladeDir + RadSec-QUIC AAA/CoA/PoD + 0-RTT mirrored failover |
| Debezium + Kafka + ClickHouse | Built-in live exact `DEC128` HTAP (`VerifyParity`) + `DEDB SDEP` append rings + `clade-bi` |
| External RBAC / Audit Proxy | Engine-enforced `VIEW` sensitization, CladeDir Inherited Rights Filters, and `SDEP` session accounting |

---

## Honest Trade-Offs (Know Before You Adopt)

1. **Design around a primary access hierarchy up front.** Just like DynamoDB single-table design, hierarchical engines reward knowing your primary OLTP aggregates — except CladeDB gives you real multi-level trees, inline cross-tree `LINK`s, secondary indexes, live columnar HTAP, and **`clade-mcp` Principal-DBA tooling** (`clade_design_schema`, `clade_audit_schema`, `clade_benchmark_schema`) so your coding agent scientifically designs and empirically proves `PagesRead=1` schemas in under two minutes.
2. **Typed SDKs & DL/I instead of SQL ORMs.** Clients speak strongly typed Go (`pkg/clade`), TypeScript, Python, C-ABI, and `DBD::Clade` (`DBI::MT`), with zero-boilerplate client generation from `clade-mcp`.
3. **Zero lock-in escape hatch.** `cladectl export --format jsonl|parquet` always works in both Community and Scale editions (even above Community's 200 GiB soft write cap).
