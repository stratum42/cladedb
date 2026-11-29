# CladeDB Python SDK (`cladedb`)

Zero-dependency pure-Python 3 implementation of CladeDB's canonical little-endian binary wire protocol (`ALPN: cladedb-dli/1`), IEEE 754-2008 16-byte BID128 `Dec128`, fluent DL/I `SSA` builder, and async QUIC client (`CladeClient` / `PCB`).

## Features

- **Zero required dependencies** for the complete `cladedb-dli/1` binary codec (`wire.py`) and fluent `SSA` builder (`ssa.py`).
- **All 16 wire operations** (`Op.HELLO` through `Op.REORG_ADMIN = 0x10`) and **all 15 tagged dynamic value types** (`NULL`, `BOOL`, `INT64`, `UINT64`, `FLOAT64` with canonical QNaN `0x7ff8000000000000`, `STRING`, `BYTES`, `DEC128` BID128, `LOHandle`, `LinkPtr`, `RID`, `BitString`, `TimestampNS`, `UUID`, `LIST`).
- **Bit-exact golden wire compatibility** verified byte-for-byte against Go `pkg/wire` (`sdk/golden_vectors.json`).
- **Async QUIC client (`client.py`)** supporting `aioquic` (`pip install aioquic`) for direct TLS 1.3 QUIC (`ALPN: cladedb-dli/1`) connections to `claded`, plus a clean pluggable `QuicTransport` / `InMemoryTransport` interface.

## Quick Start

```python
import asyncio
from cladedb import CladeClient, SSA, Dec128

async def main() -> None:
    async with await CladeClient.connect("127.0.0.1:7443", insecure_dev_tls=True) as cli:
        print(await cli.stat("-u"))
        async with await cli.open_pcb("AgentBookingView") as pcb:
            resp = await pcb.get_unique(
                SSA("Booking").eq("locator", "CL1234").path_call(),
                SSA("Passenger").ge("pax_seq", 1),
            )
            for seg in resp.path:
                print(seg.segment, seg.rid, seg.fields)

asyncio.run(main())
```

## Running Tests

```bash
python3 -m unittest discover -s sdk/python -v
```
