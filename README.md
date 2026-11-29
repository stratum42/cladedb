# CladeDB

**CladeDB** is a single-binary hierarchical OLTP and HTAP database engine built for tree-shaped operational data, exact financial arithmetic, and low-latency multiplexed QUIC clients.

It combines durable hierarchical storage (`dbspace`), an in-memory ephemeral key/subtree tier (`MEMSPACE`), and live analytical queries over the same engine — without stitching together separate OLTP, cache, and ETL clusters.

---

## Why CladeDB

- **1-page hierarchical OLTP:** Store parent-child aggregates physically together (`HDAM`, `HIDAM`, `DEDB`) so common subtree reads complete in a single page fetch instead of multi-table joins.
- **Zero-pool multiplexed QUIC (`cladedb-dli/1`):** Hundreds of independent stateful sessions and transactions share one mTLS QUIC connection per client process — no external connection pooler, no per-worker TLS handshakes.
- **Exact 34-digit `DEC128` arithmetic:** Financial, billing, and ledger values are stored and aggregated in IEEE 754-2008 decimal128 with zero binary floating-point drift.
- **Built-in `MEMSPACE`:** RAM-only hierarchical key/subtree storage with cascading TTLs, atomic `DEC128` spend/velocity caps, fenced leases, and live QUIC watches.
- **Zero-ETL HTAP & `VIEW` scrubbing:** Run snapshot-isolated analytical rollups directly over live operational data with engine-enforced field masking and online reorganization (`A <-> M`).
- **Multi-architecture & storage-flexible:** Prepackaged binaries for macOS (`arm64`, `amd64`), Linux (`amd64`, `arm64`, `ppc64le`, `s390x`), AIX (`ppc64`), and Windows (`amd64`), supporting NVMe, SAN, HDD, Zoned SMR/ZNS, and streaming S3/tape backups.

---

## Quick Start

### 1. Download Community Edition

Grab the prepackaged archive for your platform from [GitHub Releases](https://github.com/stratum42/cladedb/releases):

```sh
tar -xzf cladedb-v1.0.0-community-darwin-arm64.tar.gz
cd cladedb-v1.0.0-community-darwin-arm64
```

Each archive includes:
- `bin/claded` — Database server daemon
- `bin/cladectl` — Schema, DL/I, `MEMSPACE`, backup, reorg, and cluster CLI
- `bin/cladestat` — Live server telemetry inspector
- `bin/clade-mcp` — Model Context Protocol server (`--read-only` supported for BI)
- `bin/clade-txmon` — Transaction monitor client

### 2. Start a Local Node

```sh
./bin/claded --data ./clade-data --listen 127.0.0.1:7443
```

### 3. Apply a Schema & Run a Query

```sh
./bin/cladectl --server 127.0.0.1:7443 status
./bin/cladectl --server 127.0.0.1:7443 ddl apply schema.ddl
```

---

## Client SDKs & Drivers (BSD-3-Clause)

All client libraries and public headers in this repository are open-source under the **BSD-3-Clause** license:

| Language / Runtime | Location | Notes |
|---|---|---|
| **Go** (stock Go 1.27+ & [Billet](https://github.com/stratum42/billet)) | [`pkg/clade`](pkg/clade), [`pkg/dli`](pkg/dli), [`pkg/wire`](pkg/wire), [`pkg/schema`](pkg/schema) | Native QUIC client, DL/I SSA builder, `DEC128`, extension streams |
| **Python 3** | [`sdk/python`](sdk/python) | Zero-dependency wire codec, `DEC128`, fluent SSA builder |
| **TypeScript / Node** | [`sdk/typescript`](sdk/typescript) | Zero-dependency wire codec, async client & sweep iterator |
| **C / C++ / Rust (C-ABI)** | [`cabi/clade_cabi.h`](cabi/clade_cabi.h) | Zero-pool stateful QUIC multiplexer (`libclade_quic.{dylib,so,a}`) |
| **Perl (`DBI::MT` / `perl5-mt`)** | [`stratum42/dbd-cladedb-mt`](https://github.com/stratum42/dbd-cladedb-mt) | Tier-1 `PERL_XS_THREADSAFE=1` DBI driver over `libclade_quic` |
| **Natural Language BI Plugin** | [`plugins/clade-bi`](plugins/clade-bi) | Read-only MCP & analyst skill over live operational `VIEW`s |

```go
import "github.com/stratum42/cladedb/pkg/clade"
```

---

## Editions & Licensing

| Feature | Community Edition | Scale Edition |
|---|---|---|
| **Price & Use** | Free for dev, test, and commercial production | Commercial license |
| **Persistent User Data** | Up to **200 GiB** (soft write-cap; reads, deletes, backups & exports always work) | Unrestricted |
| **Cluster Nodes** | Up to **2 nodes** (standalone or 2-node HA) | 3+ nodes (Quorum HA, causal mesh, WAN) |
| **Licensing Model** | Built into binary, zero phone-home | Offline Ed25519 keyfile, zero phone-home |
| **Upgrade Path** | Identical on-disk format — swap binary with zero migration | — |

The server engine source is source-private; Community Edition binaries are distributed free under the terms in [`LICENSE`](LICENSE), and all client SDKs, headers, and plugins in this repository are **BSD-3-Clause**.

---

## Documentation

- [When to Use CladeDB](docs/WHEN_TO_USE_CLADEDB.md) — Comparing CladeDB against Postgres, MongoDB, and Redis
- [Translating From Postgres, MongoDB & DynamoDB](docs/TRANSLATING_FROM_POSTGRES_MONGO_DYNAMODB.md) — Data-modeling patterns
- [Self-Assembling Fabric & Clustering](docs/SELF_ASSEMBLING_FABRIC.md) — Active-Standby, Quorum HA, discovery, and AAA
- [Storage Media, Zoned SMR/ZNS, Caching & Backup](docs/STORAGE_AND_BACKUP_GUIDE.md) — Storage profiles, tiering, and streaming `CLBK1` backups
- [Editions & Licensing](docs/EDITIONS_AND_LICENSING.md) — Community limits, Scale licensing, and zero-migration upgrades
