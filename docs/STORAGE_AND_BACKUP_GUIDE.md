# CladeDB Storage Media, Zoned SMR/ZNS, 4-Tier Caching, Inflate-on-Touch & Streaming Backup

CladeDB is engineered to run across **real** cloud, bare-metal, enterprise SAN, and archival storage estates — never locking you into local NVMe.

---

## 1. Media-Agnostic Storage Profiles (`StorageProfile`)

Each `SPACE` can auto-detect or explicitly declare its physical medium:

| Profile | Target Hardware | Automatic Engine Tuning |
|---|---|---|
| `nvme` / `nvmeof` | Local NVMe, NVMe-oF, AWS Nitro local store | High queue depth (`QD 128–256`), `io_uring` `READ_FIXED`/`WRITE_FIXED`, `16K` pages |
| `fc_san` / `iscsi` / `ficon` | Fibre Channel SAN, iSCSI, `s390x` FICON/DASD, AIX JFS2 `O_CIO` | Moderate queue depth (`QD 32–64`), `64K` stripe-friendly pages, **multipath failover retry window** (`15s` exponential backoff on transient `EIO`/`EAGAIN`), LBA-sorted dirty flushing |
| `sas_hdd` / `sata_hdd` | Rotational SAS/SATA arrays & cold local drives | Low queue depth (`QD 8–16`), **LBA-sorted sequential dirty page flushes** in `bufpool/cleaner` (eliminating random seek storms) |
| `dm_smr` / `hm_smr` / `zns` | Drive-Managed SMR HDDs, Host-Managed SMR (ZBC/ZAC), and **NVMe ZNS** | **`ZonedBlockBackend`**: translates logical `PageID` writes through a durable Zone Translation Map (ZTM) into **100% strictly sequential append-only zone writes** + background whole-zone GC & `BLKRESETZONE` — **zero 256 MiB shingle RMW cliffs** |
| `cloud_block` / `raw_block` | AWS EBS, GCP PD, raw LUNs (`/dev/dm-*`, `/dev/rhdisk*`) | Hardware device-size probing (`BLKGETSIZE64` / `IOCINFO`) without unsafe `ftruncate()`, multipath tolerance |

---

## 2. The 4-Tier Storage & Caching Hierarchy

1. **L1 — DRAM Clock-Pro Buffer Pool (`bufpool` + `memspace`):** Off-GC MemKey read-only-at-rest guarded frames + optional compressed Cold-RAM slab.
2. **L2 — Local NVMe/SSD Exclusive Ring Cache (`L2CacheBackend`):** Sits transparently in front of SAN, FICON, SAS/SATA, SMR, EBS, or S3. Warm pages evicted from L1 DRAM spill into a fixed-size, CRC32C-verified, direct-I/O NVMe circular cache (storing compressed `CLCP1` envelopes to hold 2×–5× more data). Every L3 write updates or invalidates L2 atomically.
3. **L3 — Primary Persistent Storage Tiers:** Mix heterogeneous spaces inside one database (`hot_oltp` on `nvme`/`fc_san`, `cold_hist` on `dm_smr`/`sas_hdd`).
4. **L4 — Cold Object / Archive Tier (`TieredBlockBackend`):** Demotes sealed `BlockPlane` epochs, aged `SDEP` rings, and cold `sbspace` blobs online to **S3-compatible object storage (AWS S3 / Glacier / MinIO / Ceph RGW / Cold NAS)** via a zero-dependency pure-Go SigV4 client. Historical queries transparently re-hydrate exact page ranges from L4 straight into L2 NVMe on demand.

---

## 3. Hardware-Accelerated Inflate-on-Touch (`CLCP1`)

Pages stay **compressed everywhere until touched** (L4 Object/Tape, L3 Disk/SAN/SMR, L2 NVMe Cache, and Cold L1 RAM) inside canonical `CLCP1` envelopes (header + dual CRC32C):
- **Zero premature decompression:** L4 → L2 re-hydration, L3 → L2 prefetch, L1 → L2 eviction spill, and `CLBK1` backups transfer compressed envelopes verbatim.
- **Inflate strictly on `Pin()` touch:**
  - **`ppc64le` & `aix/ppc64`:** Runtime probe for on-chip **NX GZIP** hardware coprocessor (RFC 1951 DEFLATE at 10+ GB/s, ~0% CPU), with seamless pure-Go fallback.
  - **`s390x`:** Runtime probe for silicon **DFLTCC** RFC 1951 deflate/inflate, with seamless pure-Go fallback.
  - **`amd64` / `arm64`:** 100% bit-compatible RFC 1951 DEFLATE (so volumes compressed by `ppc64le`/`aix` NX GZIP inflate natively on `s390x` DFLTCC or `arm64`/`amd64` with zero conversion!) plus zero-alloc pure-Go **LZ4** for ultra-low-latency software inflate.
- **Incompressibility short-circuit:** Pages shrinking `< 12.5%` store as `CodecNone` automatically.

---

## 4. Constant-Memory Streaming Backup & PITR (`CLBK1`)

`CLBK1` replaces full-file RAM buffering with a **constant `<= 4 MiB` RAM streaming pipeline** featuring per-block CRC32C, SHA-256 manifests, optional AES-256-GCM encryption, and non-seeking sequential restore:
- **Cold HDD / NFS / Local (`file://`)**: Multi-TB safe chunked atomic streams.
- **LTO Tape & Unix Pipes (`tape:///dev/nst0`, `pipe://-`)**: Configurable fixed blocking factor (`64 KiB` / `256 KiB`), tape-mark framing, and multi-volume sequence headers (`Vol 1/N`, `Vol 2/N`).
- **Cloud & On-Prem Object Storage (`s3://bucket/prefix`)**: Pure-Go SigV4 streaming multipart upload and sequential restore for S3-compatible cloud and on-prem object stores (AWS S3, Glacier, MinIO, Ceph RGW, Wasabi).
