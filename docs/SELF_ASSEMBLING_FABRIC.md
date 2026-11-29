# CladeDB Self-Assembling Fabric & Clustering Guide

CladeDB eliminates external coordination stacks (`etcd`, `Consul`, `Patroni`, `HAProxy`, `PgBouncer`, external OPA proxies) by unifying discovery, admission, directory policy, failover, and causal healing inside one mTLS QUIC control plane.

---

## The 3-Tier Deployment Ladder

Start simple and adopt higher tiers only when your workload requires them:

| Tier | Topology | Consistency Contract | Editions | Best For |
|---|---|---|---|---|
| **Tier 1** | **Active-Standby Pair** (`HDR` log replication + same-host `ProcessPair`) | Strict single-primary ACID; sub-second standby takeover | **Community (≤ 2 nodes)** & **Scale** | Dev, small production, cross-endian `s390x`/`aix` ↔ `amd64`/`arm64` standby pairs |
| **Tier 2** | **Strict Consensus Cluster** (`Quorum HA`, 3+ nodes) | **CP Linearizable** (`PreVote`, persistent epoch fencing, automatic failover) | **Scale (3+ nodes)** | Strict financial ledgers, seat/inventory locks, zero-overspend invariants |
| **Tier 3** | **Disaggregated Active-Active Mesh** (`BlockPlane` + Causal Mesh + Spectral Router) | **AP + Deterministic Strong Convergence** (zero-wall-clock Vector Clocks, bit-exact `DEC128` convergence on heal, verified by `CoherenceDigest`) | **Community (≤ 2 nodes)** & **Scale (3+ nodes)** | Multi-region / edge high availability, usage metering, `SDEP` streams, decoupled compute/storage |

### Honest CAP Guidance
- **Need strict invariants during a network partition** (e.g., never allow two partitioned nodes to both debit `$80` from a `$100` balance)? Use **Tier 2 (`Quorum HA`)** — epoch fencing guarantees at most one linearizable writer.
- **Need continuous multi-writer availability across partitions with mathematically verified bit-exact convergence on heal** (e.g., usage metering, append-only `SDEP` events, additive `DEC128` counters, regional directory partitions)? Use **Tier 3 (`Causal Mesh`)** — zero NTP / atomic-clock dependency and cryptographic post-heal `CoherenceDigest` verification.

---

## Inside the Unified Control Plane (`ALPN: cladedb-mesh/1`)

### 1. Zero-Config Pluggable Discovery & Typed Service Beacons
- **`--mesh-discover=mdns`** (opt-in, pure-Go RFC 6762/6763 `_cladedb-mesh._udp.local.`): Instant laptop/LAN self-assembly with zero IP/port lists. Never emits multicast unless explicitly enabled.
- **`--mesh-discover=dns:<srv-name>`** (RFC 2782 DNS-SRV): Native Kubernetes headless service and cloud service-map integration.
- **`--mesh-seeds=host:port,...`**: Static bootstrap for air-gapped data centers and WAN sites.
- **PPPoE-Style 4-Step Admission (`PADI` → `PADO` → `PADR` → `PADS`):** Stateless HMAC-SHA256 anti-spoof admission cookies carrying live load weights and cluster-ID validation before full mTLS QUIC peering.
- **Typed Service Beacons:** Nodes advertise `OLTP`, `BLOCK_PLANE`, `HTAP`, `AAA`, `HDR`, `MESH`, and `MEMSPACE` roles with automatic aging timers.

### 2. CladeDir — Partitioned Hierarchical Control Directory
- Stores nodes, tenants, users, AI agents, and policy filters as a hierarchical tree (`O=Org/OU=Site/CN=Principal`) inside `rootdbs`.
- Supports `Master`, `ReadWrite`, `ReadOnly`, and `SubordinateRef` regional partitions with per-partition vector-clock multi-master merge — no global consensus bottleneck across WAN sites.
- **Inherited Rights Filters (IRF)** cascade `VIEW` allowlists, `MaxProcOpt`, `Isolation`, and `PIIMask` down `O → OU → CN`.

### 3. RadSec-over-QUIC AAA & External RFC 6614 RadSec Bridge
- **Zero legacy MD5:** All native AAA runs exclusively over TLS 1.3 / mTLS QUIC.
- **`Access-Request` → `Access-Accept` (VSAs):** Delivers resolved `VIEW`s, `PROCOPT`, `StorageEpoch`, peer roster, edition entitlements, and session leases in one round-trip.
- **`CoA` (RFC 5176 Change of Authorization):** Live mid-session role promotion/demotion, narrowing an AI agent's `VIEW` scope, or hot-reloading a Scale license without restart.
- **`PoD` (RFC 5176 Disconnect):** Instant 1-RTT session revocation or split-brain node fencing.
- **`Accounting` (`Start` / `Interim-Update` / `Stop`):** Deduplicated by `Acct-Unique-Session-Id`; node interims drive causal anti-entropy & spectral routing while client/agent records stream directly into a `DEDB SDEP` audit ring.
- **External RFC 6614 RadSec TLS Bridge:** Federate `user@corp-realm` directly against existing enterprise RADIUS/RadSec servers (FreeRADIUS, ISE, NPS).

### 4. Multiplexed QUIC Mesh & 0-RTT Mirrored Session Failover
- **Stream 0:** Control, Service Beacons, RadSec-QUIC AAA/CoA/PoD/Accounting, CladeDir deltas, and rotating **Mirrored Session Ticket** keys.
- **Stream 1:** Causal Log anti-entropy (`VectorClock` exchange → missing CRC32C-framed `CausalLogEntry` delta pull → deterministic heal → cross-process `CoherenceDigest` verification).
- **Stream 2:** **Deterministic Spectral Load Router** (bit-identical routing weights across `amd64`, `arm64`, `ppc64le`, and `s390x` via `billet/mathcr`, zero consistent-hash thundering herds) + forwarded calls.
- **0-RTT Mirrored Session Failover (`OpSessionResume`):** Standby nodes share rotating AES-256-GCM session ticket keys; when Primary fails, `pkg/clade` clients transparently resume over 0-RTT QUIC with their authenticated AAA bindings, idempotency window, and open `VIEW` bookmarks intact — plus `OpDLIBurst` pipelined batches and `OpWatchdog` orphaned lock reclamation.
