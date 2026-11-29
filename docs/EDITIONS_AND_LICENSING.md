# CladeDB Editions & Licensing

CladeDB follows an **open periphery, commercial engine** model:
- **Open Source (`BSD-3-Clause`):** Go client & wire SDK (`pkg/clade`, `pkg/wire`, `pkg/dli`, `pkg/schema`), Python & TypeScript SDKs (`sdk/`), public C-ABI header (`cabi/`), `DBD::Clade` (`DBI::MT`), `clade-bi` MCP plugin, architecture docs, and reference blueprints.
- **Prepackaged Server Binaries (`claded`):** Distributed as **Community Edition** (free) and **Scale Edition** (commercial license).

---

## Community vs. Scale Comparison

| Capability | Community Edition (`-tags community`) | Scale Edition (`-tags scale`) |
|---|---|---|
| **Price** | **Free** (dev, test, evaluation & commercial production) | Commercial License |
| **Persistent User Data (`dbspaces` + `sbspaces`)** | Up to **200 GiB** | **Unlimited** (or custom contract cap) |
| **Cluster Nodes** | Up to **2 nodes** | **Unlimited** |
| **Core Engine (Hierarchical DL/I, Exact `DEC128`, GPU/DFP Parity, Online `A<->M` Reorg, `MEMSPACE`, All Storage Profiles incl. SMR/ZNS/SAN/L2 Cache, Inflate-on-Touch, `CLBK1` Tape/S3 Backup, `clade-bi` / `clade-mcp`)** | **100% Included** | **100% Included** |
| **Self-Assembling Fabric (mDNS, RadSec-QUIC AAA/CoA/PoD/`SDEP`, CladeDir, 0-RTT Failover, Causal Mesh)** | **Included (up to 2 nodes)** | **Unlimited multi-node & WAN federation** |
| **Strict Consensus Quorum HA (`3+` nodes)** | Requires Scale | **Included** |
| **All Target Architectures (`amd64`, `arm64`, `ppc64le`, `s390x`, `aix/ppc64`)** | **100% Included** | **100% Included** |
| **Licensing Telemetry / Phone-Home** | **Zero** | **Zero (100% offline Ed25519 signed license file)** |
| **Managed DBaaS Resale / Redistribution** | Not permitted | By commercial agreement |

---

## Graceful Limit Enforcement (Zero Data Hostage Guarantee)

CladeDB **never** corrupts data, crashes a cluster, or locks you out of your own data at an edition boundary:

1. **Fair Persistent Accounting:** Only user data (`dbspaces` + `sbspaces`) counts toward Community's `200 GiB` limit. Physical logs (`plogdbs`), circular logical logs (`llogdbs`), `tempdbs`, ephemeral RAM `memspace`, L2 read caches, online reorg (`OLR`) shadow sets, and backups are **excluded**.
2. **Early Warnings:** Loud, structured telemetry warnings trigger at **80% (`160 GiB`)** and **90% (`180 GiB`)** in logs, `cladestat`, Prometheus `/metrics`, and `clade-bi` provenance.
3. **Non-Destructive Cap at 100% (`200 GiB`):** Allocating writes (`ISRT`, growing `REPL`, `CREATE SPACE`) return structured `ERR_EDITION_STORAGE_LIMIT`. **Reads (`GU`/`GN`/`GNP`), deletes (`DLET`), online `OLR` compaction, `CLBK1` backups, and `cladectl export --format jsonl|parquet` ALWAYS remain unlocked.**
4. **30-Day Offline Expiry Grace (Scale):** Expired Scale licenses enter a 30-day loud warning grace window so a forgotten renewal **never** takes down a live production cluster at 2 AM.
5. **Zero-Migration In-Place Upgrade:** Community and Scale use the **identical canonical on-disk format**. Upgrading from Community to Scale requires **zero dump/reload** — replace the `claded` binary with the Scale build, provide `CLADEDB_LICENSE` (or `/etc/cladedb/license.clade`), and continue running. Scale licenses can also be hot-reloaded in-flight via `cladectl license apply` (`CoA`) with zero restart.
