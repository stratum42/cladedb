# CladeDB

> **Polyglot persistence is the enemy of stable systems.**

**CladeDB** is a post-polyglot, multi-architecture hierarchical OLTP + HTAP database engine built on [Billet](https://github.com/stratum42/billet) (`go1.27.4-billet`), with open-source (`BSD-3-Clause`) stock Go 1.27.4, Python 3, TypeScript, C-ABI, and `DBD::Clade` (`DBI::MT`) client SDKs.

In one self-assembling binary, CladeDB collapses what modern teams otherwise stitch together across five fragile infrastructure layers:
- **1-Page Hierarchical OLTP (`dbspace`) + Zero-Pool Multiplexed QUIC** — replaces Postgres + PgBouncer for tree-shaped aggregates (`PagesRead=1, OverflowHops=0`).
- **Hierarchical Ephemeral `MEMSPACE`** — RAM-only cascading subtree TTL, penny-exact atomic `DEC128` spend/velocity caps, fenced leases, and QUIC subtree watch (replaces Redis).
- **Zero-ETL Exact `DEC128` GPU/DFP HTAP + `clade-bi` + Principal-DBA `clade-mcp`** — replaces `Debezium + Kafka + ClickHouse` with bit-exact 34-digit IEEE 754-2008 decimal parity (`VerifyParity` / `ParitySHA256`), engine-enforced PII-masked `VIEW`s, and automated 8-law physical schema auditing & benchmarking.
- **Self-Assembling mTLS QUIC Fabric** — replaces `Patroni + etcd + Consul + OPA` with opt-in mDNS / DNS-SRV / static discovery, typed Service Beacons + PPPoE 4-step admission, `CladeDir` partitioned hierarchical directory (`O -> OU -> CN` + Inherited Rights Filters), RadSec-over-QUIC AAA (`Access`/`CoA`/`PoD`/`SDEP` Accounting) + RFC 6614 external RadSec TLS bridge, live multi-process causal anti-entropy, and **0-RTT Mirrored Session Failover**.
- **Media-Agnostic 4-Tier Storage + Inflate-on-Touch + Streaming `CLBK1` Backup** — native support for NVMe, NVMe-oF, Fibre Channel SAN, iSCSI, FICON, SAS/SATA HDDs (LBA-sorted dirty flushing), **Zoned DM-SMR / HM-SMR / NVMe ZNS** (`ZonedBlockBackend`), L2 exclusive NVMe ring cache, automatic L3↔L4 S3/Object tiering, hardware-accelerated Inflate-on-Touch (`CLCP1` RFC 1951 / LZ4), and constant-memory streaming backups to LTO tape, cold HDD, or S3.

### Editions & Quick Guides
- **Community Edition (`-tags community`):** Prepackaged binary, **free for dev, test, and commercial production** up to **200 GiB persistent user data** and **2 cluster nodes** (full engine + 2-node fabric + `MEMSPACE` + all architectures; zero phone-home; guaranteed zero-lock-in `cladectl export --format jsonl`).
- **Scale Edition (`-tags scale`):** Unrestricted storage and cluster nodes (3+ node Quorum HA, multi-node causal mesh, WAN federation) unlocked via **offline Ed25519 signed license files** with a 30-day expiry grace window, live `CoA` reload, and **zero-migration in-place upgrade** (identical on-disk format).

| Guide | What It Covers |
|---|---|
| [When to Use CladeDB](docs/WHEN_TO_USE_CLADEDB.md) | 60-second compass: Postgres vs. MongoDB vs. Redis vs. CladeDB |
| [Translating From Postgres, MongoDB & DynamoDB](docs/TRANSLATING_FROM_POSTGRES_MONGO_DYNAMODB.md) | Mental-model mapping from relational tables, JSON docs, and single-table design |
| [Self-Assembling Fabric & Clustering](docs/SELF_ASSEMBLING_FABRIC.md) | 3-tier ladder (Active-Standby Pair → Quorum CP → Causal Mesh), CAP contracts, mDNS/AAA/CladeDir |
| [Storage Media, Zoned SMR/ZNS, Caching & Backup](docs/STORAGE_AND_BACKUP_GUIDE.md) | NVMe/SAN/FICON/SMR/ZNS, L1→L4 tiering, Inflate-on-Touch, streaming `CLBK1` tape & S3 backup |
| [Editions & Licensing](docs/EDITIONS_AND_LICENSING.md) | Community `200 GiB / 2-node` vs. Scale offline Ed25519 licensing & zero-migration upgrade |
| [Greenfield Flagship Demo (`examples/clade-ai-billing/`)](examples/clade-ai-billing/README.md) | 60-second runnable 2-node AI billing demo (`go run ./examples/clade-ai-billing`) |

---

## Architecture Overview

| Layer | Packages | Capabilities |
|---|---|---|
| **1. DDL, Codec & Catalog** | `pkg/schema`, `pkg/dli`, `internal/codec`, `internal/catalog` | Declarative hierarchical DDL (`SPACE` incl. `memspace`, `PROFILE`, `COMPRESS`, `L2CACHE`; `TREE`, `SEGMENT`, `LINK`, `INDEX`, `VIEW`, `BLADE`, online `ALTER TREE`); DL/I verbs (`GU`/`GHU`/`GN`/`GNP`/`ISRT`/`REPL`/`DLET`/`SYNC`/`ROLB`/`LO_*`/`ANALYZE`) and command codes (`*D`, `*F`, `*L`, `*U`, `*V`, `*N`, `*Q`); canonical little-endian records with IEEE 754-2008 `DEC128`, `PIC`, `BITFIELD(64)`. |
| **2. 4-Tier Storage, SMR/ZNS, MEMSPACE, Inflate-on-Touch & `CLBK1` Backup** | `internal/storage/{page,io,bufpool,log,sbspace,memspace,compress,tier,crypto,backup}` | 16K/64K Castagnoli CRC32C pages; media-tuned `StorageProfile`s (`nvme`, `nvmeof`, `fc_san`, `ficon`, `iscsi`, `sas_hdd`, `sata_hdd`, `dm_smr`, `hm_smr`, `zns`, `raw_block`) with multipath retry and LBA-sorted dirty flushing; `ZonedBlockBackend` (strict sequential zone-append + ZTM + whole-zone GC); L2 exclusive NVMe ring cache; automatic L3↔L4 pure-Go SigV4 S3/Object tiering; hardware-accelerated **Inflate-on-Touch** (`CLCP1` RFC 1951 / LZ4); RAM-only hierarchical **`MEMSPACE`** (cascading subtree TTL, exact `DEC128` spend caps, leases, QUIC watch); MemKey Clock-Pro buffer pool; AES-256-GCM encryption + constant-memory **`CLBK1`** streaming backup/PITR to LTO tape, pipe, cold HDD, or S3. |
| **3. Hierarchical Access, MVCC & OLR** | `internal/hier`, `internal/tx`, `internal/dli` | Single-page RAA `HDAM`, B+Tree-indexed `HIDAM`, multi-area `DEDB` (`DDEP` + append-only `SDEP` ring), bidirectional cross-tree `LINK`s, MVCC snapshot/committed-read visibility, pessimistic `GHU` locks with deadlock detection, `VIEW` PCB sensitization/scrubbing, and zero-downtime Dual-Side (`A <-> M`) Online Reorganization. |
| **4. Self-Assembling Fabric, AAA, Edition Guard & Dual-Mode HA** | `internal/fabric`, `internal/edition`, `internal/ha`, `internal/cluster`, `internal/heal`, `internal/vp`, `internal/analytics`, `internal/blade` | Self-assembling mTLS QUIC mesh (`ALPN: cladedb-mesh/1`) with opt-in pure-Go mDNS / DNS-SRV / static discovery, typed Service Beacons + PPPoE 4-step admission, `CladeDir` partitioned multi-master directory (`O -> OU -> CN` + IRF + SubordinateRefs), RadSec-over-QUIC AAA (`Access`/`CoA`/`PoD`/`SDEP` Accounting) + external RFC 6614 RadSec TLS bridge, rotating `SessionTicketRing` for **0-RTT Mirrored Session Failover**, live multi-process Stream 1 causal anti-entropy, and bit-exact spectral load routing; build-tag `Community` (`200 GiB / 2-node`) vs `Scale` (offline Ed25519) enforcement; CP Quorum HA + HDR + ProcessPair; 7-class `billet/cond` self-healing; GPU/SIMD/DFP `ANALYTICS VP`; hot-swappable canary Extensions. |
| **5. QUIC Transport, Security & ECB Monitor** | `pkg/wire`, `internal/netvp`, `pkg/clade`, `internal/txmon`, `internal/security` | Binary QUIC multiplexed PCB streams (`ALPN: cladedb-dli/1`) with `OpDLIBurst`, `OpWatchdog`, `OpSessionResume`, `OpAAACoA`, `OpAAADisconnect`, `OpKVOp`, `OpKVWatch`, `OpReorgAdmin`; **stock Go 1.27.4 compatibility** across `pkg/*` + Python 3, TypeScript, C-ABI (`cabi/`), and `DBD::Clade` SDKs; mTLS RBAC & hash-chained `AuditLog`; off-GC ECB `clade-txmon`. |
| **6. Server, CLIs, Principal-DBA MCP & NL-BI** | `internal/server`, `internal/mcp`, `cmd/{claded,cladectl,cladestat,clade-mcp,clade-txmon,clade-keygen}`, `plugins/clade-bi` | Full `claded` daemon (`--mesh-discover`, `--license`, `--radsec-addr`, `--memspace-mb`, Prometheus `/metrics`); `cladectl` (`ddl`, `dli`, `kv`, `license status|verify|apply`, `export`, `reorg`, `backup`, `audit`, `cluster`); `cladestat`; **16-tool / 6-resource `clade-mcp`** including `clade://guide/hierarchical-design`, `clade_audit_schema` (8 classical physical laws), isolated `clade_benchmark_schema`, and 5 `--read-only` `clade_bi_*` NL-BI tools + `clade-bi` plugin. |
| **7. Blueprints, FaultSim, Chaos & Fuzzing** | `examples/clade-ai-billing`, `showcase/aerobook`, `bench`, `internal/faultsim`, `internal/chaos`, `chaos/docker`, `fuzz` | **`clade-ai-billing`** greenfield 2-node demo; **AeroBook** HTAP showcase; deterministic fault simulator (`internal/faultsim`); multi-process chaos & Porcupine linearizability verifier (`internal/chaos`); 4-arch multi-endian Docker chaos fleet (`chaos/docker`); AFL++ & Go fuzzing (`fuzz/`). |

---

## Binaries, Extensions & Polyglot SDKs

### 5 Core Binaries (`cmd/`)
- **`claded`** — Multi-VP hierarchical database daemon (`--metrics-addr`, `--rbac-policy`, `--audit-log`, `--require-auth`, `--encrypt-key-file`, `--archive-dir`, `--cluster-mode quorum|wavefunction`, `--quorum-node-id/--quorum-addr/--quorum-peers`, `--block-store-addr`, `--mesh-peers`).
- **`cladectl`** — DL/I, DDL, `ANALYZE`, `BLADE`, Online Reorganization (`reorg start|status|pause|resume|abort|list`), encrypted hot backup & PITR (`backup create|verify|restore-pitr`), tamper-evident audit verification (`audit verify`), cluster & wavefunction inspection (`cluster status|wavefunction|reconcile`), checkpoint, and status CLI (`--json`, `--trace`).
- **`cladestat`** — Live flag-driven telemetry inspector (buffer pool hit ratio, background LRU page cleaners & `MemKey` flips, `0-STW` GC pauses, HDAM RAA overflow, `sbspace` dedup & paged directory cache, `LLog` floor pinning & dual-trigger checkpoints, MVCC CLOG paging & frozen horizon, `-r` Online Reorg table, `-h` Quorum/Wavefunction/HDR telemetry, `-g heal` structured `ON`-condition self-healing stats, active Extensions, GPU/SIMD/DFP dispatches).
- **`clade-mcp`** — Model Context Protocol (`stdio` / Streamable HTTP) server exposing **14 tools** (9 core tools covering schema inspection, DL/I execution/explain, live telemetry, `clade_online_reorg`, and analytics preview + **5 read-only Natural Language BI tools**: `clade_bi_discover`, `clade_bi_query`, `clade_bi_timeseries`, `clade_bi_anomaly_detect`, `clade_bi_drilldown`, plus `clade://bi/semantic-model`) with strict `--read-only` / `CLADE_BI_READONLY=1` governance that omits and refuses all mutating tools (`clade_apply_ddl`, `clade_ext_canary`, `clade_online_reorg`).
- **`clade-txmon`** — Standalone off-GC ECB Transaction Monitor driving prioritized `InputList` / `DeferredList` workloads over pooled QUIC PCB streams.

### CladeDB Natural Language BI (`clade-bi`) Gemini / Antigravity Plugin (`plugins/clade-bi/`)
- **Zero-ETL Natural Language BI over Live Operational HTAP**: Installable Gemini / Antigravity plugin (`./plugins/clade-bi/install.sh`) bundling `plugin.json`, a strict `--read-only` `clade_bi` MCP server (`mcp_config.json`), the `clade-nlbi` discovery-first skill, a dedicated `bi-analyst` subagent, and always-on governance rules (`rules/AGENTS.md`).
- **Exact Financials, Parity Proofs & 1-Page Drilldowns**: Translates plain-English analytical questions into lock-free read-only `VIEW` (`PROCOPT(G)`, `ISOLATION snapshot`/`committed_read`, server-side PII `FIELDS` scrubbing) hierarchical rollups with exact 34-digit IEEE 754-2008 `DEC128` arithmetic, dual-gated `VerifyParity: true` (`ParitySHA256`) proofs, z-score/IQR anomaly detection, and instant 1-page RAA subtree drill-downs (`ExecTrace`) with zero ETL pipelines.

### 3 Hot-Swappable `Service Module` Extensions (`blades/`)
- **`blades/trigram` (`v1`, `v2`)** — Trigram secondary-index extension with verified live `v1 -> v2` hot-swap and `*CURRENT`/`*PRV` BLMD binder-chain compatibility checks.
- **`blades/vecindex`** — Quantized `int8` vector similarity & dot-product scoring extension (`OpTopKDotI8` / preference scoring).
- **`blades/yield_rules` (`v1`, `v2_bad`, `v2_good`)** — Dynamic airline yield-pricing extension demonstrating automatic sub-microsecond canary rollback (`v2_bad -> v1`, `0` dropped transactions) and zero-downtime promotion (`v1 -> v2_good`).

### Client SDKs (`pkg/clade`, `sdk/python`, `sdk/typescript`)
- **Go SDK (`pkg/{dli,wire,schema,clade}`)** — Compiles natively under **both `go1.27.4-billet` AND stock Go 1.27.4** (`!goexperiment.billetruntime` pure-Go BID128 `Dec128`, MSB-0 `BitString`, `PIC` validator, canonical NaN, and reflection `AssignRecord`), verified via live cross-toolchain QUIC interop.
- **Python 3 SDK (`sdk/python/`)** & **TypeScript SDK (`sdk/typescript/`)** — Zero-dependency canonical little-endian `cladedb-dli/1` codecs (all 16 `Op`s, all 15 value tags, exact IEEE 754-2008 BID128 `Dec128`), fluent `SSA` builders, and async `CladeClient`/`PCB`/`SweepIterator` APIs verified for **4-way byte-for-byte wire identity** against `sdk/golden_vectors.json`.

### Zero-Pool QUIC C-ABI Shared Library (`cabi/`) & Companion `DBD::Clade` Driver
- **Zero-Pool Stateful QUIC Session Multiplexer (`cabi/`, `libclade_quic.dylib` / `libclade_quic.so`)** — Standalone C11/C++17 shared library (`cabi/clade_cabi.h`, built via `./cabi/build.sh` using `go build -buildmode=c-shared`) allowing C, C++, Rust, and Perl XS callers across many OS threads to multiplex **hundreds of independent stateful DL/I PCB sessions + UOWs over ONE single shared QUIC connection per `(addr, tls_profile, principal)`** — eliminating connection pooling (`0` pool locks, `0` per-worker TLS handshakes).
  - Opaque `uint64_t` handles (`clade_pcb_t`, `clade_sweep_t`, `clade_blob_t`) stored in a 64-shard Go handle table (zero Go pointers cross CGO), refcounted transport sharing with singleflight dial deduplication & auto-reconnect, live `clade_mux_stats()`, and full `CGO_ENABLED=0` cross-build compatibility.
  - **Compact Canonical Little-Endian Binary TLV Codec** (`cabi/codec_tlv.go`, zero JSON on the hot path): lossless typed encoding/decoding of `NULL`, `BOOL`, `INT64`, `UINT64`, `FLOAT64`, `STRING`, `BYTES`, `DEC128` (both 16-byte BID128 and exact decimal string), `UUID`, `TIMESTAMP`, `SBLOB` (24B), `LINK` (16B), `BITFIELD`, and `RID` across single-segment calls, `*D` multi-segment path calls, and pull-driven streaming `GN`/`GNP` sweeps (`clade_pcb_sweep_open*` / `clade_sweep_next`).
  - Full control-plane & extended API: parameterized `?` DL/I statement binder (`clade_pcb_exec_stmt*`), `SYNC`/`ROLB`, GPU/SIMD `ANALYTICS VP` (`clade_pcb_analyze`), `sbspace` SBLOBs (`clade_pcb_sblob_put`/`get` + `clade_blob_*`), and Stream 0 `DDL`, `stat`, and live `A <-> M` Online Reorganization (`clade_ctrl_ddl`/`stat`/`reorg`).
  - Verified via Go `-race` tests (`cabi/cabi_test.go`) and a 16-pthread C11 stress proof (`cabi/c_multithread_test.c`) asserting `shared_quic_conns == 1` across `64` concurrent stateful PCB streams with `0` leaked streams/connections.
- **Companion `DBD::Clade` Tier-1 `DBI::MT` Driver (`dbd-clade-mt`)** — Thread-safe `PERL_XS_THREADSAFE=1` XS driver for `perl5-mt` + `DBI::MT` linking directly against `libclade_quic`, replacing `DBI::MT::Pool` with zero-pool QUIC session multiplexing (verified across 8 `MT::Worker` threads × 8 concurrent stateful `$dbh` PCBs = 64 active PCB streams over 1 single QUIC connection at **15,239 ops/s / 45,717 segs/s** on Apple M2 Max).

---

## v1.0 Production Hardening (Rung 4)

- **Deterministic Fault Simulation & 4.89M Fuzz Executions (`internal/faultsim/`, `fuzz/`)**:
  - **60** seeded power-loss trials, **207** torn sectors, **120** mid-recovery crash idempotency trials, `ENOSPC` graceful refusal, silent CRC32C bit-flip detection, and **120** live hierarchical + OLR fault sequences (`0` oracle mismatches).
  - **`2,003,223`** real persistent-mode **AFL++** executions (`6,502` edges across 5 targets, `0` crashes, `0` hangs) + **`2,887,782`** native Go `go test -fuzz` executions (6 targets, `0` crashes), catching and permanently regressing 4 real production bugs (`bufpool` magic-header CRC bypass, OLR `ScanRoots` early-stop, `UnmarshalReorgCursor` 24.47 GiB OOM DoS, and `page.Compact`/`UpdateSlot` overlap panics).
- **Chaos-Style Userspace Multi-Process Chaos & Linearizability Verifier (`internal/chaos/`)**:
  - In-process TCP/UDP `FaultProxy` (asymmetric partitions, jitter, drops, blackholes) paired with an exact Wing-Gong/Porcupine register linearizability checker (`linearize.go`, negative-tested against stale reads, zombie split-brain, double-linearized indeterminate writes, and illegal CAS).
  - Drives 3 real OS multi-process chaos campaigns: (1) 5-node CP Quorum `SIGSTOP`/`SIGCONT` zombie-primary fencing + mid-write `SIGKILL` WAL recovery (`LINEARIZABLE=true`, `0` zombie split-brain writes), (2) 3-way split-brain + `5D -> 6D` isometric Hilbert expansion on the Wavefunction Mesh (`100%` `CoherenceDigest` convergence), and (3) live Dual-Side `A <-> M` Online Reorganization under lossy QUIC + `SIGKILL`.
- **4-Architecture Multi-Endian Docker Chaos Fleet (`chaos/docker/`)**:
  - Self-cleaning 3-stage harness (`./chaos/docker/run_multiarch_chaos.sh`) executing live across **Big-Endian s390x (`linux/s390x`)** and **Little-Endian `linux/amd64`, `linux/arm64`, and `linux/ppc64le`** containers (`clade-parity-probe` + `claded`/`cladectl`/`cladestat`).
  - Proves exact 4-way 256-bit cryptographic parity (`Wavefunction.StateDigest`, `CoherenceDigest`, `BID128`, `pkg/wire`, `internal/codec`, `CLPG` CRC32C), cross-endian QUIC DL/I & bidirectional HDR replication across `docker pause`/`unpause` cgroup freezes and `docker network disconnect`/`connect` NetNS partitions, Big-Endian `s390x` live `A <-> M` OLR + `SIGKILL` recovery, and **zero-conversion cross-endian cold volume portability** (raw Big-Endian `s390x` `dataDir` mounted directly into Little-Endian `amd64` and `arm64`).
- **Dual-Mode High Availability (`internal/ha/`, `internal/cluster/`)**:
  - **CP Multi-Node Quorum HA**: LSN-qualified leader election, durable CRC32C monotonic `FenceGuard`, automatic standby promotion, zombie-primary write rejection (`HTTP 503 /readyz`), and `OpHARedirect` forwarding.
  - **Global Active-Active Wavefunction Mesh**: Zero-wall-clock deterministic split-step unitary ring propagator (`billet/mathcr` + `billet/vec.SumCR`), isometric Hilbert space expansion (`3D <-> 5D` & `5D -> 6D`), decoupled `(EngineEpoch, StorageEpoch)` versioned TCP block storage, and **3-way split-brain dynamic log replay coherence** (`100%` bit-identical `CoherenceDigest` & `Wavefunction.StateDigest`, `0` lost disjoint / `SDEP` / `Dec128` delta writes, audited conflict resolution).
- **Structured `ON`-Condition Dynamic Self-Reassembly (`internal/heal/`)**:
  - All 7 canonical `billet/cond` in-place self-healing conditions (`CLADE_CORRUPT_PAGE`, `CLADE_EXT_FAULT`, `CLADE_STORAGE_EPOCH_STALE`, `CLADE_SPLIT_BRAIN`, `CLADE_SPACE_FULL`, `CLADE_RAA_OVERFLOW`, `CLADE_VP_FAULT`) wired live into `claded`, `cladestat -g heal`, Prometheus `/metrics`, `audit.jsonl`, and `clade-mcp`.
- **Security, Encryption At Rest, Hot Backup & PITR (`internal/storage/{crypto,backup}`, `internal/security/`)**:
  - Transparent **AES-256-GCM** page & SBLOB encryption with AAD page-swap tamper rejection and instant envelope KEK rotation (`RotateMasterKey`), online hot backup + continuous `llog` archive shipping + LSN/timestamp **Point-in-Time Recovery (PITR)**, **mTLS Principal -> VIEW/MaxProcOpt RBAC**, tamper-evident **SHA-256 hash-chained JSONL audit log**, and zero-dependency **Prometheus `/metrics` + `/healthz` + `/readyz`**.

---

## Large-Volume Bounded-Residency Storage Architecture

CladeDB maintains flat `O(1)` Go heap residency when on-disk databases, logs, transaction histories, and Smart Large Object stores grow far larger than RAM (`working-set >> bufpool`):

- **64-Shard `bufpool` + Background LRU Page Cleaners (`internal/storage/bufpool/`)**: 64 cache-line-padded `pageTableShard` `RWMutex` partitions with atomic `Frame` fast-path state keep `Pin` cache hits, `Unpin`, and `Stats` completely off the global Clock-Pro mutex; an `O(dirty)` intrusive doubly-linked list ordered by ascending `dirtySeq` feeds enterprise continuous background LRU page cleaners (`EnableCleaners: true` by default in `claded`, `LRUMaxDirty`/`LRUMinDirty` hysteresis, `TriggerClean()`) so cold evictions hit clean victims without foreground writeback stalls.
- **Streaming 3-Pass Recovery, `LLog` Wraparound Floor Pinning & Dual-Trigger Auto-Checkpointing (`internal/storage/log/`)**: `PLog.ForEach` and `LLog.ForEach` stream crash recovery in constant memory (spilling uncommitted UOW undo records beyond 64 KiB to an immediately-unlinked Castagnoli CRC32C-checked scratch file); per-segment `(seqNo, minLSN, maxLSN)` floor pinning (`SetCheckpointFloor`, `SetArchiveFloor`, `SetFloorFunc`, `SetPressureHandler`) prevents circular `LLog` rotation from silently overwriting uncheckpointed, unarchived, or active-UOW recovery segments; `CheckpointManager` drives coalesced dual-trigger checkpoints (`Interval`, `MaxRedoBytes`, `PLogFillThreshold`) plus bulk-writer `ReserveWriteHeadroom` pacing.
- **Bounded-Frame Paged MVCC CLOG + Frozen Horizon (`internal/tx/`)**: Replaces unbounded transaction-status maps with a fixed-frame LRU-cached `16 KiB` paged Commit Log (`dataDir/clade.clog`, `8 B/UOW`, `2,048 UOWs/page`) and lock-free atomic watermarks; on checkpoint completion, `claded` advances `AdvanceFrozenHorizon` (respecting active `IsoSnapshot` readers) to compact finished all-committed pages into a 1-bit-per-page summary bitset (`~6 KiB` per 100M UOWs).
- **Paged COW `SBStore` B+Tree Directory + Extent Runs (`internal/storage/sbspace/`)**: Stores object, SHA-256 dedup, deferred-reclaim, and physically coalescing free-space indexes inside fixed-LRU-cached CRC32C `PageSBMeta` Copy-On-Write B+Trees with `extentRun` coalescing, overflow extent pages, and alternating double-buffered v2 superblocks.
- **Constant-Size v2 OLR Cursor, `pageBitmap` & Borrowed-Slice Probing (`internal/hier/`)**: Streaming v2 `ReorgCursor` WAL checkpoints stay `< 512 B` regardless of tree size via anchor/key high-watermarks and a bounded-frame paged remap directory; GC-pointer-free `pageBitmap` (`1 bit/page`) replaces per-page Go maps across `HDAM`/`HIDAM`/`DEDB`; zero-copy `VisitSlotBorrowed` and `ReadEnvelopeHeaderBorrowed` probe keys and MVCC visibility directly on pinned frames without payload allocations.
- **Live Observability (`stat`, `cladestat`, Prometheus `/metrics`)**: Exposes buffer pool fast hits, cleaner flushes, clean/dirty evictions, `LLog` wrap waits and pinned floor LSN, auto-checkpoint triggers and headroom waits, MVCC CLOG cached/spilled pages and frozen UOW horizon, and `sbspace` directory cache residency and evictions.

---

## AeroBook Flagship HTAP Showcase (`showcase/aerobook/`)

**AeroBook** models a global Airline Passenger Service System (PSS), Dynamic Yield Engine, and Live Hub Ground-Stop (IROPS) Rebooking system across three hierarchical trees (`FlightInventory` 8-area DEDB + `SDEP`, `PNR` single-page HDAM with bidirectional `LINK`s + deduped passport/boarding-pass `SBLOB`s, and `DisruptionHub` HIDAM) protected by five sensitized `VIEW`s:

1. **Phase 1 — Provision & Seed**: Applies declarative DDL, builds/loads all 3 `Service Module` Extensions, and seeds a multi-hub global flight network.
2. **Phase 2 — Peak Booking Storm (`InputList`)**: Drives concurrent multi-leg bookings, 1-page `*D` Path Calls, and `trigram` searches — proving `0` oversold seats, `100%` 1-page RAA hits, `sbspace` SHA-256 dedup, PCB `VIEW` sensitization, and `0 ns` GC STW pauses.
3. **Phase 3 — Live Hub Ground-Stop (IROPS) + Zero-ETL GPU/SIMD/DFP Analytics**: Cancels hub flights and rebooks displaced passengers on `DeferredList` while `InputList` bookings continue uninterrupted and `ANALYTICS VP` executes parity-verified `DEC128`, Ozaki `SumCR`, and `OpTopKDotI8` pushdowns live over MVCC snapshots.
4. **Phase 4 — Live `Service Module` Canary Rollback, Hot-Swap & `SERRC` Fault Containment**: Stages `yield_rules` `v2_bad` mid-storm (auto-rolls back in nanoseconds with `0` drops), promotes `v2_good`, hot-swaps `trigram` `v1 -> v2` with verified `v1` unload, and injects `FAULT_PROBE` ECBs contained with `100%` UOW rollback.
5. **Phase 4B — Hierarchical Dual-Side (`A -> M`) Online Reorganization Under Live Peak Traffic**: Fragments `PNR` anchor `0` via post-IROPS hold-and-cancel churn (overflowing confirmed PNRs to `3.00` pages/call), then runs `StartOnlineReorg("PNR", 128)` over QUIC **while** `clade-txmon` concurrently executes live `BOOK_PNR`, `FETCH_ITIN` (`*D` + `FOLLOW LINK`), `SEARCH_PAX` (`trigram`), and GPU/SIMD `ANALYTICS VP` pushdowns — proving `0` drops, `overflow_hops -> 0`, `RAAHitRate -> 1.000`, hot `*D` probes restored from `3.00 -> 1.00` pages/call, `TombstonesReclaimed > 0`, and intact bidirectional `LINK`s (`ON DELETE RESTRICT`) & Extensions.
6. **Phase 5 — Real OS `SIGKILL` Crash Recovery**: Kills `claded` mid-flight post-OLR, restarts with 3-phase `plog`/`llog` recovery, and verifies `100%` committed PNR survival, `0%` uncommitted survival, exact-penny `DEC128` revenue conservation, and `sbspace.VerifyIntegrity()`.
7. **Phase 6 — Canonical 3-Arch Cross-Endian `AeroBookMasterDigest`**: Produces a deterministic SHA-256 digest (`f6668241b24008d89ece29bece470dbeb263b1eb11b6689e5da3f2c814fd6fff`) verified bit-for-bit identical across Apple Silicon (`darwin/arm64`), x86-64 (`linux/amd64`), and Big-Endian POWER9 (`aix/ppc64`), both before and after Dual-Side `A -> M` Online Reorganization.

---

## Headline 3-Architecture Bare-Metal Benchmarks

Verified across **33/33** passing packages and **5/5** native `-lto=thin` binaries on bare-metal **Apple M2 Max** (`darwin/arm64` LE), **Intel Core Ultra 7 265K** (`linux/amd64` LE), and **POWER9** (`aix/ppc64` **Big-Endian**) — see [bench/CLADEDB_BENCH.md](bench/CLADEDB_BENCH.md) for the complete tables, Rung 4 hardening report, methodologies, and cross-platform bug audit.

| Metric | Apple M2 Max (`darwin/arm64`, LE) | Intel Core Ultra 7 265K (`linux/amd64`, LE) | POWER9 (`aix/ppc64`, **BE**) |
|---|---|---|---|
| **Hardware Buffer Pool Guard (`MemKey`)** | `darwin/mprotect` | Live Intel PKU (`linux/pku`) | Live AIX 32-key AMR (`aix/ukey32`) |
| **4-Level Disk-Pressure Subtree Fetch (`*D` vs 4-Table JOIN)** | **200.1 µs** vs 403.0 µs (**2.01×**, **12.0×** fewer pages, **7.07×** fewer faults) | **388.4 µs** vs 1,353.4 µs (**3.48×**; up to **5.8×**, **12.0×** fewer pages, **7.05×** fewer NVMe faults) | **429.6 µs** vs 938.7 µs (**2.19×**, **12.0×** fewer pages, **7.07×** fewer disk faults) |
| **Online Reorg Under Live Load (`A->M`, `156->0` ovfl)** | **713.5 ms** (`1,011` live ops, **`0` drops**, `1.000` hit) | **43.58 ms** (**16.4×** faster, `314.6 µs` OLTP, **`0` drops**) | **340.6 ms** (**2.1×** faster, `1,688 µs` OLTP, **`0` drops**) |
| **`clade-txmon` ECB Throughput** | **488K TPS** (`InputList` p50 `5.88 µs`) | **940K median / 1.037M peak TPS** (`p50 3.42 µs`) | **432K median / 434K peak TPS** (3c / 24 SMT-8) |
| **`ANALYTICS VP` Ozaki `SumCR` vs Scalar (32K rows)** | **17.47× faster** (`40.91M rows/s`) | **9.27× faster** (`22.60M rows/s`) | **22.54× faster** (**40,050×** fewer allocs) |
| **`DEDB SDEP` Group Commit GC STW Pause** | **0 ns** | **0 ns** | **0 ns** (`1,098` zero-STW cycles) |
| **Live `Service Module` Canary Auto-Rollback** | **125 ns** (`0` drops) | **72 ns** (`0` drops) | Auto-rolled back (`0` drops) |
| **Cross-Endian HDR `llog` Replication** | Standby (`480/480` frames, `0` lag, bit-identical) | Live `IORING_OP_SEND_ZC` (`200/200`, `0` lag) | Primary -> macOS Standby (`480/480`, `0` lag, bit-identical) |
| **Post-OLR Canonical `AeroBookMasterDigest`** | `f6668241...814fd6fff` | `f6668241...814fd6fff` (5/5 modes) | `f6668241...814fd6fff` (HW DFP & scalar) |

---

## Building & Testing

Ensure `go` from the **Billet** (`go1.27.4-billet`) toolchain is first in `PATH` (client packages under `./pkg/...` also build and test natively with stock Go 1.27.4):

```sh
# Build all 5 binaries (standard or -lto=thin)
go build ./cmd/claded ./cmd/cladectl ./cmd/cladestat ./cmd/clade-mcp ./cmd/clade-txmon

# Run full test suite (all 38 tested packages: FaultSim, Chaos & Linearizability,
# Quorum HA, Wavefunction Mesh, ON-Condition Self-Heal, Crypto/PITR, RBAC/Audit,
# Natural Language BI MCP, Large-Volume Scale, C-ABI, AeroBook Phase 4B OLR & SIGKILL)
go test -count=1 ./...

# Run Chaos userspace multi-process chaos & linearizability suite under -race
go test -v -race -count=1 ./internal/chaos

# Run 4-architecture multi-endian Docker chaos fleet (BE s390x + LE amd64/arm64/ppc64le)
./chaos/docker/run_multiarch_chaos.sh

# Install CladeDB Natural Language BI (clade-bi) Gemini / Antigravity plugin (--read-only)
./plugins/clade-bi/install.sh

# Build Zero-Pool QUIC C-ABI shared library (libclade_quic.dylib / libclade_quic.so)
./cabi/build.sh

# Run race detector across core packages, C-ABI multiplexer, hardening subsystems, CLI, & benchmarks
go test -race -count=1 ./pkg/... ./cabi ./internal/chaos ./internal/ha ./internal/cluster ./internal/heal \
  ./internal/security ./internal/storage/crypto ./internal/storage/backup \
  ./internal/server ./internal/mcp ./cmd/cladectl ./bench

# Verify Polyglot SDK golden wire parity (Python 3 & Node/TypeScript)
python3 -B -m unittest discover -s sdk/python -v
node --test sdk/typescript/test/wire.test.mjs

# Run head-to-head benchmark suite (including BenchmarkOnlineReorg_UnderLiveLoad)
go test -v -count=1 -bench=. -benchmem -benchtime=1s ./bench/...

# Online Reorganization, Backup/PITR, Cluster & Audit CLI examples
cladectl reorg start PNR --anchors 256 --uor-size 16 --wait
cladectl backup create ./backups/snap-001
cladectl audit verify ./data/audit.jsonl
cladectl cluster wavefunction
cladestat -r -h -g heal
```

## License

BSD-3-Clause. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
