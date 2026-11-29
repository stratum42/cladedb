/*
 * Copyright 2026 The CladeDB Authors. All rights reserved.
 * Use of this source code is governed by a BSD-style
 * license that can be found in the LICENSE file.
 *
 * clade_cabi.h — Zero-Pool QUIC Stateful Session Multiplexer C11 ABI
 *
 * Architectural Overview:
 *   libclade_quic exposes CladeDB's QUIC DL/I transport (ALPN "cladedb-dli/1") to
 *   C, C++, Rust, and Perl XS (DBD::Clade / perl5-mt) callers with ZERO
 *   connection pooling:
 *     - All OS threads targeting the same (addr, tls_profile, principal) share
 *       ONE single underlying authenticated QUIC transport connection.
 *     - Each clade_pcb_t handle is 1 dedicated bidirectional QUIC stream on
 *       that shared connection = 1 independent stateful DL/I PCB cursor + UOW.
 *     - Closing a clade_pcb_t closes ONLY its QUIC stream; the shared QUIC
 *       connection stays open until the last PCB detaches or
 *       clade_mux_shutdown() is called.
 *     - All handles are opaque uint64_t IDs backed by a sharded Go handle
 *       table (zero Go pointers ever cross the CGO boundary).
 *
 * ============================================================================
 * COMPACT CANONICAL LITTLE-ENDIAN BINARY TLV SPECIFICATION (ZERO JSON!)
 * ============================================================================
 *
 * All multi-byte integers are unsigned/signed little-endian (unaligned-safe;
 * decode via memcpy or byte shifts in C). Strings are UTF-8 without trailing
 * NUL bytes.
 *
 * 1. Value Tags (uint8_t clade_tlv_tag_t) & Payloads:
 *
 *   Tag  Name                  Payload Layout
 *   ---  --------------------  -----------------------------------------------
 *    0   CLADE_TLV_NULL        (0 bytes)
 *    1   CLADE_TLV_BOOL        uint8_t val (0 = false, 1 = true)
 *    2   CLADE_TLV_INT64       int64_t val (8 bytes LE)
 *    3   CLADE_TLV_UINT64      uint64_t val (8 bytes LE)
 *    4   CLADE_TLV_FLOAT64     double val (8 bytes LE IEEE-754 binary64)
 *    5   CLADE_TLV_STRING      uint32_t len + uint8_t utf8[len]
 *    6   CLADE_TLV_BYTES       uint32_t len + uint8_t raw[len]
 *    7   CLADE_TLV_DEC128      uint8_t bid128[16] (LE IEEE 754-2008 BID128)
 *                              + uint16_t str_len
 *                              + uint8_t ascii_dec[str_len] (exact decimal str)
 *                              [Input rule: if str_len > 0, server/CABI parses
 *                               ascii_dec into exact Dec128 (bid128 may be all
 *                               zeros!); if str_len == 0, bid128 is decoded.]
 *                              [Output rule: CABI ALWAYS populates BOTH the
 *                               exact 16-byte BID128 AND exact ascii_dec str!]
 *    8   CLADE_TLV_UUID        uint8_t uuid[16] (raw 16-byte RFC 4122 UUID)
 *    9   CLADE_TLV_TIMESTAMP   int64_t unix_ns_utc (8 bytes LE)
 *   10   CLADE_TLV_SBLOB       uint8_t handle24[24] (LE LOHandle:
 *                                SpaceID:u16, Flags:u16, Gen:u32,
 *                                OID:u64, Size:u64)
 *   11   CLADE_TLV_LINK        uint8_t link20[20] (LE LinkPtr:
 *                                TreeID:u16, SegID:u16, Flags:u32,
 *                                TargetRID:12B [AreaID:u16,PageID:u64,Slot:u16])
 *   12   CLADE_TLV_BITFIELD    uint32_t nbits + uint32_t byte_len
 *                              + uint8_t packed_msb0[byte_len]
 *   13   CLADE_TLV_RID         uint8_t rid12[12] (LE RID:
 *                                AreaID:u16, PageID:u64, SlotIdx:u16)
 *
 * 2. Input Container: fields_tlv (used by clade_pcb_exec_dli / exec_stmt*):
 *
 *   [uint32_t field_count]
 *   Repeated field_count times:
 *     [uint16_t name_len]
 *     [uint8_t  name_utf8[name_len]]
 *     [uint8_t  tag]
 *     [tag payload]
 *
 * 3. Input Container: params_tlv (used by clade_pcb_exec_stmt_tlv /
 *    clade_pcb_sweep_open_tlv for lossless typed '?' parameter binding):
 *
 *   [uint32_t param_count]
 *   Repeated param_count times:
 *     [uint8_t  tag]
 *     [tag payload]
 *
 * 4. Output Container: clade_result_t.wire_buf (returned segments / *D path):
 *
 *   Header (8 bytes):
 *     [uint32_t magic   = CLADE_WIRE_TLV_MAGIC (0x42444C43, ASCII "CLDB" LE)]
 *     [uint16_t version = CLADE_WIRE_TLV_VERSION (2)]
 *     [uint16_t flags]  (bit 0 = CLADE_WIRE_FLAG_PATH_CALL if from resp.Path)
 *   Body:
 *     [uint32_t seg_count]  (equals clade_result_t.seg_count)
 *     Repeated seg_count times:
 *       [uint16_t seg_name_len]
 *       [uint8_t  seg_name_utf8[seg_name_len]]
 *       [uint16_t rid_area_id]
 *       [uint64_t rid_page_id]
 *       [uint16_t rid_slot_idx]
 *       [uint16_t schema_gen]
 *       [uint32_t field_count]
 *       Repeated field_count times (canonically sorted ascending by field name):
 *         [uint16_t field_name_len]
 *         [uint8_t  field_name_utf8[field_name_len]]
 *         [uint8_t  tag]
 *         [tag payload]
 */

#ifndef CLADE_CABI_H
#define CLADE_CABI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* --- Opaque Handle Types (0 == invalid handle) --- */

typedef uint64_t clade_pcb_t;          /* 1 handle = 1 dedicated QUIC stream = 1 PCB + UOW */
typedef uint64_t clade_sweep_t;        /* 1 handle = 1 active streaming GN/GNP cursor */
typedef uint64_t clade_blob_t;         /* 1 handle = 1 open sbspace Smart Large Object */
typedef uint64_t clade_alpn_conn_t;    /* 1 handle = 1 TLS 1.3 custom-ALPN QUIC connection */
typedef uint64_t clade_alpn_stream_t;  /* 1 handle = 1 concurrent bidi stream on an ALPN conn */
typedef uint64_t clade_ext_stream_t;   /* 1 handle = 1 multiplexed OpOpenExtStream on cladedb-dli/1 */

/* --- Return Codes --- */

#define CLADE_OK             0
#define CLADE_ERR_INVALID   -1   /* Invalid handle, NULL arg, parse/TLV error */
#define CLADE_ERR_TRANSPORT -2   /* QUIC dial/stream/timeout/IO error */
#define CLADE_ERR_PROTOCOL  -3   /* Wire framing / codec error */
#define CLADE_ERR_BUSY      -4   /* PCB busy (e.g., active sweep still open) */
#define CLADE_ERR_REDIRECT  -5   /* Server returned HA leader redirect */
#define CLADE_ERR_DLI       -6   /* Server rejected control/sync/rollback/LO/analyze op */

/* --- Binary TLV Constants --- */

#define CLADE_WIRE_TLV_MAGIC      ((uint32_t)0x42444C43u) /* "CLDB" LE */
#define CLADE_WIRE_TLV_VERSION    ((uint16_t)2u)
#define CLADE_WIRE_FLAG_PATH_CALL ((uint16_t)0x0001u)

typedef enum clade_tlv_tag {
    CLADE_TLV_NULL      = 0,
    CLADE_TLV_BOOL      = 1,
    CLADE_TLV_INT64     = 2,
    CLADE_TLV_UINT64    = 3,
    CLADE_TLV_FLOAT64   = 4,
    CLADE_TLV_STRING    = 5,
    CLADE_TLV_BYTES     = 6,
    CLADE_TLV_DEC128    = 7,
    CLADE_TLV_UUID      = 8,
    CLADE_TLV_TIMESTAMP = 9,
    CLADE_TLV_SBLOB     = 10,
    CLADE_TLV_LINK      = 11,
    CLADE_TLV_BITFIELD  = 12,
    CLADE_TLV_RID       = 13
} clade_tlv_tag_t;

/* --- Connection Options (zero-initialize before populating) --- */

typedef struct clade_connect_opts {
    int32_t     insecure_dev_tls; /* Non-zero: TLS 1.3 InsecureSkipVerify (dev/loopback) */
    const char *tls_cert;         /* Optional client cert PEM path (mTLS) */
    const char *tls_key;          /* Optional client key PEM path (mTLS) */
    const char *tls_ca;           /* Optional server CA PEM path */
    const char *server_name;      /* Optional TLS SNI ServerName override */
    const char *auth_token;       /* Optional OpAuth bearer token (or "principal:token") */
    const char *principal;        /* Optional explicit OpAuth principal name */
    int32_t     timeout_ms;       /* Per-call & dial timeout in ms (<=0 uses 30000 ms) */
    int32_t     trace;            /* Non-zero: enable per-call wire.FlagTrace on PCB */
    int32_t     allow_0rtt;       /* Non-zero: enable QUIC 0-RTT early-data dialing */
} clade_connect_opts_t;

/* --- Shared QUIC Multiplexer Telemetry --- */

typedef struct clade_mux_stats {
    uint64_t shared_quic_conns;   /* Currently active shared QUIC transport connections */
    uint64_t active_pcb_streams;  /* Currently open bidirectional QUIC PCB streams */
    uint64_t total_pcb_opens;     /* Cumulative successful clade_pcb_open calls */
    uint64_t total_calls;         /* Cumulative DL/I calls executed */
    uint64_t total_sweeps;        /* Cumulative streaming sweep cursors opened */
    uint64_t total_syncs;         /* Cumulative SYNC commits */
    uint64_t total_rollbacks;     /* Cumulative ROLB rollbacks */
    uint64_t reused_quic_conns;   /* Cumulative attaches that reused an existing QUIC conn */
    uint64_t active_sweeps;       /* Currently open streaming sweep cursors */
    uint64_t active_blobs;        /* Currently open clade_blob_t handles */
} clade_mux_stats_t;

/* --- Execution Trace Telemetry --- */

typedef struct clade_trace {
    uint32_t pages_read;
    uint32_t raa_hits;
    uint32_t overflow_hops;
    uint32_t reserved;
    uint64_t latency_ns;
    char     index_used[64];
    char     blade_used[64];
    char     isolation[32];
} clade_trace_t;

/* --- DL/I Call & Sweep Result --- */

typedef struct clade_result {
    char          status[4];  /* NUL-terminated DL/I status: "", "GE", "GB", "II", "AC", "AM", "FD", etc. */
    uint32_t      seg_count;  /* Number of segments encoded in wire_buf (0 if none) */
    uint64_t      tx_id;      /* Active server UOW TxID on this PCB (0 if none) */
    uint8_t      *wire_buf;   /* C-allocated LE TLV buffer; free with clade_result_free() */
    size_t        wire_len;   /* Byte length of wire_buf */
    clade_trace_t trace;      /* Per-call execution trace telemetry */
} clade_result_t;

/* ============================================================================
 * Shared QUIC Multiplexer & PCB Lifecycle API
 * ============================================================================ */

/* Returns live atomic counters from the shared QUIC multiplexer. */
int clade_mux_stats(clade_mux_stats_t *out);

/* Cleanly tears down idle/remaining shared QUIC connections (safe at shutdown). */
int clade_mux_shutdown(void);

/*
 * Opens 1 stateful DL/I PCB on a dedicated bidirectional QUIC stream over the
 * shared QUIC transport connection for (addr, tls_profile, principal).
 * Returns non-zero clade_pcb_t on success, or 0 on error (writing err_buf).
 */
clade_pcb_t clade_pcb_open(
    const char                 *addr,
    const char                 *view,
    const clade_connect_opts_t *opts,
    char                       *err_buf,
    size_t                      err_cap);

/*
 * Closes ONLY this PCB's QUIC stream (committing open UOW if commit_on_close!=0,
 * otherwise rolling back). Keeps the shared QUIC connection alive for all other
 * active PCBs; closes the QUIC connection only when the last PCB detaches.
 */
int clade_pcb_close(
    clade_pcb_t pcb,
    int         commit_on_close,
    char       *err_buf,
    size_t      err_cap);

/* Enables (enabled != 0) or disables (enabled == 0) per-call FlagTrace on pcb. */
int clade_pcb_set_trace(clade_pcb_t pcb, int enabled);

/* Updates the per-call timeout in milliseconds on pcb (<=0 resets to 30000 ms). */
int clade_pcb_set_timeout(clade_pcb_t pcb, int32_t timeout_ms);

/* Returns the currently active server UOW TxID on pcb (0 if none or invalid). */
uint64_t clade_pcb_tx_id(clade_pcb_t pcb);

/* ============================================================================
 * High-Performance DL/I Execution & Parameterized Statement API
 * ============================================================================ */

/*
 * Executes a structured DL/I call on pcb's QUIC stream.
 *   verb:              "GU", "GN", "GNP", "GHU", "GHN", "GHNP", "ISRT", "REPL",
 *                      "DLET", "SYNC", "ROLB" (case-insensitive).
 *   ssas / n_ssas:     Array of canonical SSA strings (e.g. "ORDER*D(order_id = 'O1')").
 *   fields_tlv / len:  Optional binary TLV field map (NULL/0 if unused).
 *   follow_links:      Optional cross-tree link name(s) (first element bound to FollowLink).
 *   out:               Receives status, seg_count, wire_buf/wire_len, trace.
 *                      Caller MUST call clade_result_free(out) when finished.
 *
 * Returns CLADE_OK (0) whenever the server returned a DL/I PCB status code
 * (including "", "GA", "GK", "GE", "GB", "II", "DJ", "DA", "AC", "AM", "FD");
 * inspect out->status (and err_buf for diagnostic text on non-OK statuses).
 * Returns negative CLADE_ERR_* on invalid handle/args/parse/transport errors.
 */
int clade_pcb_exec_dli(
    clade_pcb_t    pcb,
    const char    *verb,
    const char   **ssas,
    size_t         n_ssas,
    const uint8_t *fields_tlv,
    size_t         fields_len,
    int            follow_link_count,
    const char   **follow_links,
    clade_result_t *out,
    char          *err_buf,
    size_t         err_cap);

/*
 * Parses and executes a parameterized DL/I statement with positional '?' params:
 *   Examples:
 *     "GU RecordLocator*D(pnr_id = ?) Segment*D TicketCoupon"
 *     "ISRT ORDER VALUES(order_id = ?, customer = ?, total = ?)"
 *     "ISRT ORDER(order_id = ?) LINE VALUES(line_no = ?, sku = ?, qty = ?)"
 *     "GHU ORDER(order_id = ?)"
 *     "REPL VALUES(status = ?, total = ?)"
 *     "DLET"
 *     "GN ORDER(status = ?)"
 *     "GU ORDER*D(order_id = ?) LINE*D(line_no = ?) FOLLOW LINK item_ref"
 *     "SYNC" / "ROLB" / "DDL ..." / "ANALYZE ..." / "REORG ..." / "STAT ..."
 *
 * Each params[i] C string is safely bound into the parsed AST (never string
 * interpolated): NULL -> NULL, canonical base-10 integer (no leading zero) ->
 * INT64, decimal with '.' -> DEC128, otherwise STRING.
 * For 100% lossless explicit parameter typing (e.g. from Perl SVs or binary
 * handles), use clade_pcb_exec_stmt_tlv().
 */
int clade_pcb_exec_stmt(
    clade_pcb_t     pcb,
    const char     *stmt,
    const char    **params,
    size_t          n_params,
    const uint8_t  *fields_tlv,
    size_t          fields_len,
    clade_result_t *out,
    char           *err_buf,
    size_t          err_cap);

/*
 * Same as clade_pcb_exec_stmt(), except positional '?' parameters are encoded
 * in the canonical params_tlv binary container (exact typed tags: INT64,
 * UINT64, FLOAT64, DEC128, BOOL, STRING, BYTES, UUID, TIMESTAMP, SBLOB, LINK,
 * BITFIELD, RID, NULL).
 */
int clade_pcb_exec_stmt_tlv(
    clade_pcb_t     pcb,
    const char     *stmt,
    const uint8_t  *params_tlv,
    size_t          params_len,
    const uint8_t  *fields_tlv,
    size_t          fields_len,
    clade_result_t *out,
    char           *err_buf,
    size_t          err_cap);

/* Frees out->wire_buf and zeroes wire_buf/wire_len/seg_count (safe on NULL). */
void clade_result_free(clade_result_t *res);

/* ============================================================================
 * Streaming GN / GNP Sweep Cursor API (Native QUIC Flow-Control Backpressure)
 * ============================================================================ */

/*
 * Opens a pull-driven streaming sweep cursor on pcb's QUIC stream.
 * Accepts "GN ...", "GNP ...", "GHN ...", "GHNP ...", "SWEEP GN ...", etc.
 * While a sweep is open on pcb, other calls on the same pcb return
 * CLADE_ERR_BUSY until the sweep reaches EOF (*done == 1) or is closed.
 * Returns non-zero clade_sweep_t on success, or 0 on error.
 */
clade_sweep_t clade_pcb_sweep_open(
    clade_pcb_t  pcb,
    const char  *stmt,
    const char **params,
    size_t       n_params,
    char        *err_buf,
    size_t       err_cap);

/* Same as clade_pcb_sweep_open(), using lossless typed params_tlv. */
clade_sweep_t clade_pcb_sweep_open_tlv(
    clade_pcb_t    pcb,
    const char    *stmt,
    const uint8_t *params_tlv,
    size_t         params_len,
    char          *err_buf,
    size_t         err_cap);

/*
 * Pulls the next streamed segment chunk from the QUIC stream.
 *   - When a chunk is available: *done = 0, out is populated (caller MUST free
 *     via clade_result_free(out)), returns CLADE_OK (0).
 *   - At FlagEndOfStream: *done = 1, out is zeroed, returns CLADE_OK (0).
 *   - On error: *done = 1, err_buf populated, returns negative CLADE_ERR_*.
 */
int clade_sweep_next(
    clade_sweep_t   sweep,
    clade_result_t *out,
    int            *done,
    char           *err_buf,
    size_t          err_cap);

/* Releases the sweep cursor (idempotent; drains briefly or sends STOP_SENDING). */
int clade_sweep_close(clade_sweep_t sweep);

/* ============================================================================
 * Transaction, Analytics VP & Control Stream 0 API
 * ============================================================================ */

/* Commits the active Unit of Work on pcb (DL/I SYNC). status_out may be NULL (4B). */
int clade_pcb_sync(
    clade_pcb_t pcb,
    char       *status_out,
    char       *err_buf,
    size_t      err_cap);

/* Rolls back the active Unit of Work on pcb (DL/I ROLB). status_out may be NULL (4B). */
int clade_pcb_rollback(
    clade_pcb_t pcb,
    char       *status_out,
    char       *err_buf,
    size_t      err_cap);

/*
 * Invokes the Analytics VP (GPU/SIMD pushdown) scoped to pcb's VIEW and TxID.
 *   req_json: JSON object accepting either snake_case or CamelCase keys:
 *     op ("SUM"|"DOT"|"MIN"|"MAX"|"AVG"|"COUNT"|"FILTER_COUNT"|"TOPK_DOT_I8"),
 *     segment, field, field_b, group_by_field (or group_by), query_vec_i8,
 *     top_k, filter (SSA qual string), verify_parity (bool).
 *   resp_json_out: C-allocated NUL-terminated JSON containing:
 *     Status, Message, Count, SumDec128 (exact decimal string!), SumF64,
 *     MinF64, MaxF64, AvgF64, SumI64, Backend, ParityVerified, ParitySHA256,
 *     LatencyNS, PagesScanned, Groups, TopK.
 *   Caller MUST free *resp_json_out with clade_free().
 */
int clade_pcb_analyze(
    clade_pcb_t  pcb,
    const char  *req_json,
    char       **resp_json_out,
    size_t      *resp_len_out,
    char        *err_buf,
    size_t       err_cap);

/*
 * Applies transactional DDL over QUIC Control Stream 0 (reusing any open
 * shared QUIC transport for (addr, opts)).
 * If out_msg != NULL, *out_msg receives a C-allocated NUL-terminated summary
 * string (free via clade_free()).
 */
int clade_ctrl_ddl(
    const char                 *addr,
    const clade_connect_opts_t *opts,
    const char                 *ddl,
    char                      **out_msg,
    char                       *err_buf,
    size_t                      err_cap);

/*
 * Queries live CladeDB stat telemetry over QUIC Control Stream 0.
 * flags: e.g. "json", "-a", "-p", "-d", "-g gpu", "ddl", "catalog", "checkpoint".
 * *out_json receives a C-allocated NUL-terminated buffer (free via clade_free()).
 */
int clade_ctrl_stat(
    const char                 *addr,
    const clade_connect_opts_t *opts,
    const char                 *flags,
    char                      **out_json,
    size_t                     *out_len,
    char                       *err_buf,
    size_t                      err_cap);

/*
 * Invokes Online Reorganization (OLR A <-> M) over QUIC Control Stream 0.
 * action: "start" | "status" | "pause" | "resume" | "abort" | "list".
 * *out_json receives a C-allocated NUL-terminated JSON payload (free via clade_free()).
 */
int clade_ctrl_reorg(
    const char                 *addr,
    const clade_connect_opts_t *opts,
    const char                 *action,
    const char                 *tree,
    uint32_t                    new_anchors,
    uint32_t                    uor_size,
    uint32_t                    pace_ms,
    char                      **out_json,
    size_t                     *out_len,
    char                       *err_buf,
    size_t                      err_cap);

/* ============================================================================
 * Smart Large Object (sbspace SBLOB) API
 * ============================================================================ */

/*
 * Creates an SBLOB in space_name within pcb's UOW and writes its canonical
 * 24-byte LE LOHandle into handle24_out (pass directly via CLADE_TLV_SBLOB!).
 */
int clade_pcb_sblob_put(
    clade_pcb_t    pcb,
    const char    *space_name,
    const uint8_t *data,
    size_t         len,
    uint8_t        handle24_out[24],
    char          *err_buf,
    size_t         err_cap);

/*
 * Reads the full SBLOB identified by handle24.
 * *data_out receives a C-allocated byte buffer (NULL if 0 bytes); free with
 * clade_free().
 */
int clade_pcb_sblob_get(
    clade_pcb_t    pcb,
    const uint8_t  handle24[24],
    uint8_t      **data_out,
    size_t        *len_out,
    char          *err_buf,
    size_t         err_cap);

/* Handle-based streaming/random-access SBLOB API (clade_blob_t). */
clade_blob_t clade_blob_open(
    clade_pcb_t    pcb,
    const char    *space_name,
    const uint8_t *existing_handle24, /* NULL to create new SBLOB */
    uint16_t       flags,
    const uint8_t *initial_data,
    size_t         initial_len,
    uint8_t        handle24_out[24],  /* Optional (may be NULL) */
    char          *err_buf,
    size_t         err_cap);

int clade_blob_read(
    clade_blob_t   blob,
    int64_t        offset,
    uint32_t       length,
    uint8_t      **data_out,
    size_t        *len_out,
    char          *err_buf,
    size_t         err_cap);

int clade_blob_write(
    clade_blob_t   blob,
    int64_t        offset,
    const uint8_t *data,
    size_t         len,
    uint8_t        handle24_out[24],  /* Optional updated 24B handle */
    char          *err_buf,
    size_t         err_cap);

int clade_blob_stat(
    clade_blob_t   blob,
    uint8_t        handle24_out[24],  /* Optional */
    uint64_t      *size_out,          /* Optional */
    char          *err_buf,
    size_t         err_cap);

int clade_blob_close(clade_blob_t blob);

/* ============================================================================
 * Generic Custom-ALPN mTLS QUIC Multiplexer API
 * ============================================================================ */

/*
 * Dials a mandatory TLS 1.3 QUIC connection negotiating a caller-specified ALPN
 * protocol. Shares the process-wide 64-shard opaque uint64_t handle table with
 * DL/I PCB handles inside the single libclade_quic shared library.
 *   addr:        Target host:port (required).
 *   alpn:        TLS 1.3 ALPN protocol token (required, e.g. "custom-proto/1").
 *   cert_path:   Optional client certificate PEM path (mTLS; requires key_path).
 *   key_path:    Optional client private key PEM path (mTLS; requires cert_path).
 *   ca_path:     Optional CA certificate PEM path used to verify the server.
 *                When NULL/empty, verifies against the OS system trust store.
 *   server_name: Optional TLS SNI ServerName override.
 *   timeout_ms:  Dial/handshake timeout in ms (<=0 uses 30000 ms).
 *
 * Uses hybrid PQ + classical TLS 1.3 curve preferences (X25519MLKEM768
 * preferred with X25519/P-256/P-384/P-521 fallback) and generous QUIC
 * flow-control windows (>=16 MiB stream, >=64 MiB connection, KeepAlive 15s).
 * Returns non-zero clade_alpn_conn_t on success, or 0 on error (writing err_buf).
 */
uint64_t clade_alpn_connect(
    const char *addr,
    const char *alpn,
    const char *cert_path,
    const char *key_path,
    const char *ca_path,
    const char *server_name,
    int32_t     timeout_ms,
    char       *err_buf,
    size_t      err_cap);

/*
 * Cleanly closes an ALPN QUIC connection with a QUIC ApplicationErrorCode and
 * reason string, and frees the connection handle.
 * Returns CLADE_OK (0) on success, or CLADE_ERR_INVALID (-1) on bad handle.
 */
int32_t clade_alpn_disconnect(
    uint64_t    conn_h,
    uint64_t    app_close_code,
    const char *reason,
    char       *err_buf,
    size_t      err_cap);

/*
 * Opens a new concurrent bidirectional QUIC stream on conn_h. Safe to call
 * concurrently from multiple OS threads sharing the same conn_h.
 * Returns non-zero clade_alpn_stream_t on success, or 0 on error (writing err_buf).
 */
uint64_t clade_alpn_open_stream(
    uint64_t conn_h,
    int32_t  timeout_ms,
    char    *err_buf,
    size_t   err_cap);

/*
 * Writes exact len bytes to stream_h. If fin != 0, cleanly closes the write
 * half (sending QUIC FIN) after writing so the peer observes EOF on its read
 * side while keeping the caller's read side open for the response.
 * Passing buf == NULL is permitted when len == 0 (e.g. to send FIN only).
 * Safe for full-duplex use concurrently with clade_alpn_stream_read().
 * Returns CLADE_OK (0) on success, or negative CLADE_ERR_* on error.
 */
int32_t clade_alpn_stream_write(
    uint64_t       stream_h,
    const uint8_t *buf,
    size_t         len,
    int32_t        fin,
    int32_t        timeout_ms,
    char          *err_buf,
    size_t         err_cap);

/*
 * Reads up to cap bytes from stream_h into caller-supplied buf.
 *   out_len: Receives number of bytes written to buf (required).
 *   out_eof: Set to 1 on clean io.EOF without returning an error (required).
 *            Note: both *out_len > 0 and *out_eof == 1 may occur together on
 *            the final chunk.
 * On peer connection closure (e.g. QUIC ApplicationErrorCode), returns
 * CLADE_ERR_TRANSPORT (-2) with the peer application code and reason in err_buf
 * (and queryable via clade_alpn_conn_error()).
 */
int32_t clade_alpn_stream_read(
    uint64_t stream_h,
    uint8_t *buf,
    size_t   cap,
    size_t  *out_len,
    int32_t *out_eof,
    int32_t  timeout_ms,
    char    *err_buf,
    size_t   err_cap);

/*
 * Cancels the read side (STOP_SENDING), closes the write side, and frees
 * stream_h. Returns CLADE_OK (0) on success, or CLADE_ERR_INVALID (-1).
 */
int32_t clade_alpn_stream_close(
    uint64_t stream_h,
    char    *err_buf,
    size_t   err_cap);

/*
 * Inspects the error state of conn_h without closing or freeing it.
 *   - Connection alive: sets *out_app_code = 0 (if non-NULL), clears err_buf,
 *     and returns CLADE_OK (0).
 *   - Connection closed by peer or transport: sets *out_app_code to the peer's
 *     QUIC ApplicationErrorCode (e.g. 0x5176, or 0 for non-application
 *     transport/idle errors), writes the close reason to err_buf, and returns
 *     CLADE_ERR_TRANSPORT (-2).
 *   - Invalid handle: writes diagnostic to err_buf and returns CLADE_ERR_INVALID (-1).
 */
int32_t clade_alpn_conn_error(
    uint64_t  conn_h,
    uint64_t *out_app_code,
    char     *err_buf,
    size_t    err_cap);

/* ============================================================================
 * Multiplexed Extension Stream API (OpOpenExtStream 0x18 / OpExtFrame 0x19)
 * ============================================================================ */

/*
 * Opens a bidirectional extension stream (OpOpenExtStream 0x18) on an
 * authenticated "cladedb-dli/1" QUIC connection.
 *   conn_h:       Either a clade_pcb_t handle (reusing its shared QUIC
 *                 connection, with retained refcount) OR a clade_alpn_conn_t
 *                 connected with ALPN "cladedb-dli/1" (lazily initializing
 *                 Stream 0 OpHello if not already opened).
 *   ext_name:     Registered server extension stream protocol name (required).
 *   init_payload: Optional initial bytes attached as base64 in Metadata
 *                 ("init_payload_b64"); may be NULL when init_len == 0.
 *   init_len:     Byte length of init_payload.
 *   timeout_ms:   Handshake timeout in ms (<=0 uses 30000 ms).
 * Returns non-zero clade_ext_stream_t on success, or 0 on error (writing err_buf).
 */
uint64_t clade_ext_open_stream(
    uint64_t       conn_h,
    const char    *ext_name,
    const uint8_t *init_payload,
    size_t         init_len,
    int32_t        timeout_ms,
    char          *err_buf,
    size_t         err_cap);

/*
 * Sends one OpExtFrame (0x19) carrying req[0..req_len) and reads the server's
 * OpExtFrame response payload into a newly allocated C buffer.
 *   out_rsp: Receives C-allocated response bytes (NULL if 0B); caller MUST
 *            free via clade_free_bytes() or clade_free().
 *   out_len: Receives byte length of *out_rsp.
 * Returns CLADE_OK (0) on success, or negative CLADE_ERR_* on error.
 */
int32_t clade_ext_frame_exchange(
    uint64_t       stream_h,
    const uint8_t *req,
    size_t         req_len,
    uint8_t      **out_rsp,
    size_t        *out_len,
    int32_t        timeout_ms,
    char          *err_buf,
    size_t         err_cap);

/*
 * Cleanly closes an extension stream handle and releases its resources.
 * Returns CLADE_OK (0) on success, or negative CLADE_ERR_* on error.
 */
int32_t clade_ext_stream_close(
    uint64_t stream_h,
    char    *err_buf,
    size_t   err_cap);

/* ============================================================================
 * Memory Management
 * ============================================================================ */

/* Frees any buffer allocated by libclade_quic (safe on NULL). */
void clade_free(void *ptr);

/* Typed alias of clade_free() for uint8_t* buffers (e.g. clade_ext_frame_exchange). */
void clade_free_bytes(uint8_t *ptr);

#ifdef __cplusplus
}
#endif

#endif /* CLADE_CABI_H */
