# CladeDB TypeScript SDK (`@cladedb/sdk`)

Zero-dependency TypeScript / ESM implementation of CladeDB's canonical little-endian binary wire protocol (`ALPN: cladedb-dli/1`), exact IEEE 754-2008 16-byte BID128 `Dec128`, fluent DL/I `SSA` builder, and typed `CladeClient` / `PCB` interface.

## Features

- **Zero dependencies** — uses only standard Web/ECMAScript primitives (`Uint8Array`, `DataView`, `BigInt`, `TextEncoder`, `TextDecoder`), compatible with Node.js (22.6+ native `.ts` execution), Deno, Bun, and browsers.
- **All 16 wire operations** (`Op.Hello = 1` through `Op.ReorgAdmin = 0x10`) and **all 15 tagged dynamic value types** (`Null`, `Bool`, `Int64`, `Uint64`, `Float64` with canonical QNaN `0x7ff8000000000000`, `String`, `Bytes`, `Dec128` BID128, `LOHandle`, `LinkPtr`, `RID`, `BitString`, `TimestampNS`, `UUID`, `List`).
- **Bit-exact golden wire compatibility** verified byte-for-byte against Go `pkg/wire` (`sdk/golden_vectors.json`).
- **Typed `CladeClient` & `PCB` (`src/client.ts`)** over pluggable `QuicTransport` / `BidiStream` interfaces (matching `pkg/clade` methods: `applyDDL`, `stat`, `bladeAdmin`, `reorgAdmin`, `openPCB`, `getUnique`, `insert`, `insertPath`, `sweep`, `analyze`, `loOpen`/`loRead`/`loWrite`/`loStat`, `sync`, `rollback`, `close`, `abort`).

## Quick Start

```ts
import { CladeClient, ssa, Dec128, type QuicTransport } from "@cladedb/sdk";

async function run(transport: QuicTransport) {
  const client = await CladeClient.fromTransport(transport);
  try {
    const pcb = await client.openPCB("AgentBookingView");
    pcb.withTrace(true);
    const resp = await pcb.getUnique(
      ssa("Booking").eq("locator", "CL1234").pathCall(),
      ssa("Passenger").ge("balance", Dec128.fromString("100.00")),
    );
    console.log(resp.path, resp.trace);
    await pcb.close();
  } finally {
    await client.close();
  }
}
```

## Running Tests

```bash
node --test sdk/typescript/test/wire.test.mjs
```
