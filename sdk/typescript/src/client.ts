// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

import { CmdCode, coerceSSAs, type SSAInput } from "./ssa.ts";
import {
  Flag,
  HEADER_SIZE,
  MAX_FRAME_PAYLOAD,
  Op,
  Verb,
  decodeAnalyzeResponse,
  decodeAuthResponse,
  decodeExtAdminResponse,
  decodeCallResponse,
  decodeClosePCBResponse,
  decodeDDLResponse,
  decodeErrorPayload,
  decodeHARedirect,
  decodeHeader,
  decodeHelloResponse,
  decodeLOResponse,
  decodeStatResponse,
  decodeOpenPCBResponse,
  decodeReorgAdminResponse,
  encodeAnalyzeRequest,
  encodeAuthRequest,
  encodeExtAdminRequest,
  encodeCallRequest,
  encodeClosePCBRequest,
  encodeDDLRequest,
  encodeFrame,
  encodeHelloRequest,
  encodeLOOpenRequest,
  encodeLOReadRequest,
  encodeLOStatRequest,
  encodeLOWriteRequest,
  encodeStatRequest,
  encodeOpenPCBRequest,
  encodeReorgAdminRequest,
  type AnalyzeRequest,
  type AnalyzeResponse,
  type AuthRequest,
  type CallRequest,
  type CallResponse,
  type Header,
  type LOHandle,
  type LOResponse,
  type ReorgAdminRequest,
  type ReorgAdminResponse,
  type SegmentData,
} from "./wire.ts";

export class CladeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CladeError";
  }
}

export class DLIError extends CladeError {
  readonly status: string;

  constructor(status: string, message = "") {
    super(message ? `dli ${status || "AD"}: ${message}` : `dli ${status || "AD"}`);
    this.name = "DLIError";
    this.status = status;
  }
}

export class RedirectError extends CladeError {
  readonly leaderAddr: string;
  readonly epoch: bigint;
  readonly reason: string;

  constructor(leaderAddr: string, epoch: bigint, reason = "") {
    super(`cladedb: HA redirect to ${leaderAddr} (epoch=${epoch}): ${reason}`);
    this.name = "RedirectError";
    this.leaderAddr = leaderAddr;
    this.epoch = epoch;
    this.reason = reason;
  }
}

export interface BidiStream {
  write(data: Uint8Array): Promise<void>;
  readExactly(n: number): Promise<Uint8Array>;
  close(): Promise<void>;
  reset(errorCode?: number): Promise<void>;
}

export interface QuicTransport {
  openStream(): Promise<BidiStream>;
  close(): Promise<void>;
}

export type MockFrameHandler = (
  header: Header,
  payload: Uint8Array,
) => Array<{ op: Op; flags?: number; payload: Uint8Array }>;

export class InMemoryBidiStream implements BidiStream {
  private readonly handler: MockFrameHandler;
  private rx = new Uint8Array(0);
  private tx = new Uint8Array(0);
  closed = false;

  constructor(handler: MockFrameHandler) {
    this.handler = handler;
  }

  async write(data: Uint8Array): Promise<void> {
    if (this.closed) throw new CladeError("stream closed");
    this.tx = concatBytes(this.tx, data);
    while (this.tx.byteLength >= HEADER_SIZE) {
      const hdr = decodeHeader(this.tx);
      const total = HEADER_SIZE + hdr.payloadLen;
      if (this.tx.byteLength < total) break;
      const payload = this.tx.slice(HEADER_SIZE, total);
      this.tx = this.tx.slice(total);
      for (const reply of this.handler(hdr, payload)) {
        const frame = encodeFrame(reply.op, reply.payload, reply.flags ?? Flag.None, hdr.reqId);
        this.rx = concatBytes(this.rx, frame);
      }
    }
  }

  async readExactly(n: number): Promise<Uint8Array> {
    if (this.rx.byteLength < n) throw new CladeError("unexpected EOF on stream");
    const out = this.rx.slice(0, n);
    this.rx = this.rx.slice(n);
    return out;
  }

  async close(): Promise<void> {
    this.closed = true;
  }

  async reset(): Promise<void> {
    this.closed = true;
  }
}

export class InMemoryTransport implements QuicTransport {
  private readonly handler: MockFrameHandler;
  closed = false;

  constructor(handler: MockFrameHandler) {
    this.handler = handler;
  }

  async openStream(): Promise<BidiStream> {
    return new InMemoryBidiStream(this.handler);
  }

  async close(): Promise<void> {
    this.closed = true;
  }
}

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  if (a.byteLength === 0) return b.slice();
  if (b.byteLength === 0) return a;
  const out = new Uint8Array(a.byteLength + b.byteLength);
  out.set(a, 0);
  out.set(b, a.byteLength);
  return out;
}

async function readFrame(stream: BidiStream): Promise<{ header: Header; payload: Uint8Array }> {
  const hdrBytes = await stream.readExactly(HEADER_SIZE);
  const header = decodeHeader(hdrBytes);
  const payload = header.payloadLen > 0 ? await stream.readExactly(header.payloadLen) : new Uint8Array(0);
  return { header, payload };
}

function checkFrameError(header: Header, payload: Uint8Array): void {
  if (header.op === Op.HARedirect) {
    const redir = decodeHARedirect(payload);
    throw new RedirectError(redir.leaderAddr, redir.epoch, redir.reason);
  }
  if ((header.flags & Flag.Error) !== 0) {
    const ep = decodeErrorPayload(payload);
    throw new DLIError(ep.status || "AD", ep.message);
  }
}

export class SweepIterator implements AsyncIterableIterator<CallResponse> {
  private readonly stream: BidiStream;
  private done = false;

  constructor(stream: BidiStream) {
    this.stream = stream;
  }

  [Symbol.asyncIterator](): AsyncIterableIterator<CallResponse> {
    return this;
  }

  async next(): Promise<IteratorResult<CallResponse>> {
    if (this.done) return { value: undefined, done: true };
    const { header, payload } = await readFrame(this.stream);
    if ((header.flags & Flag.EndOfStream) !== 0) {
      this.done = true;
      if ((header.flags & Flag.Error) !== 0) checkFrameError(header, payload);
      return { value: undefined, done: true };
    }
    checkFrameError(header, payload);
    if (header.op !== Op.DLISweepChunk) {
      this.done = true;
      await this.stream.reset(0);
      throw new CladeError(`unexpected frame op ${header.op} during sweep`);
    }
    return { value: decodeCallResponse(payload), done: false };
  }

  async close(): Promise<void> {
    if (!this.done) {
      this.done = true;
      await this.stream.reset(0);
    }
  }
}

export class PCB {
  private readonly stream: BidiStream;
  readonly pcbId: bigint;
  readonly viewName: string;
  private currentTxId = 0n;
  private reqSeq = 1n;
  private traceEnabled = false;
  private isClosed = false;

  constructor(stream: BidiStream, pcbId: bigint, viewName: string) {
    this.stream = stream;
    this.pcbId = pcbId;
    this.viewName = viewName;
  }

  get txId(): bigint {
    return this.currentTxId;
  }

  withTrace(enabled = true): this {
    this.traceEnabled = enabled;
    return this;
  }

  private flagsForCall(req: CallRequest): number {
    let flags = 0;
    if (this.traceEnabled) flags |= Flag.Trace;
    if ((req.pathData && req.pathData.length > 0) || (req.ssas ?? []).some((s) => (s.cmds & CmdCode.PathCall) !== 0)) {
      flags |= Flag.PathCall;
    }
    return flags;
  }

  async call(req: CallRequest, reqId?: bigint): Promise<CallResponse> {
    if (this.isClosed) throw new CladeError("PCB stream closed");
    const norm: CallRequest = {
      ...req,
      viewName: req.viewName || this.viewName,
      txId: req.txId ?? this.currentTxId,
    };
    const id = reqId ?? ++this.reqSeq;
    const payload = encodeCallRequest(norm);
    await this.stream.write(encodeFrame(Op.DLICall, payload, this.flagsForCall(norm), id));
    const { header, payload: rp } = await readFrame(this.stream);
    checkFrameError(header, rp);
    const resp = decodeCallResponse(rp);
    if (norm.verb === Verb.SYNC || norm.verb === Verb.ROLB) {
      if (resp.status === "") this.currentTxId = 0n;
    } else if (resp.txId !== 0n) {
      this.currentTxId = resp.txId;
    }
    return resp;
  }

  getUnique(...ssas: SSAInput[]): Promise<CallResponse> {
    return this.call({ verb: Verb.GU, ssas: coerceSSAs(ssas) });
  }

  getNext(...ssas: SSAInput[]): Promise<CallResponse> {
    return this.call({ verb: Verb.GN, ssas: coerceSSAs(ssas) });
  }

  getNextInParent(...ssas: SSAInput[]): Promise<CallResponse> {
    return this.call({ verb: Verb.GNP, ssas: coerceSSAs(ssas) });
  }

  getHoldUnique(...ssas: SSAInput[]): Promise<CallResponse> {
    return this.call({ verb: Verb.GHU, ssas: coerceSSAs(ssas) });
  }

  getHoldNext(...ssas: SSAInput[]): Promise<CallResponse> {
    return this.call({ verb: Verb.GHN, ssas: coerceSSAs(ssas) });
  }

  getHoldNextInParent(...ssas: SSAInput[]): Promise<CallResponse> {
    return this.call({ verb: Verb.GHNP, ssas: coerceSSAs(ssas) });
  }

  insert(segment: string, fields: Record<string, unknown>, ...ssas: SSAInput[]): Promise<CallResponse> {
    return this.call({ verb: Verb.ISRT, segment, fields, ssas: coerceSSAs(ssas) });
  }

  insertPath(pathData: SegmentData[], ...ssas: SSAInput[]): Promise<CallResponse> {
    return this.call({ verb: Verb.ISRT, pathData, ssas: coerceSSAs(ssas) });
  }

  replace(fields: Record<string, unknown>, ...ssas: SSAInput[]): Promise<CallResponse> {
    return this.call({ verb: Verb.REPL, fields, ssas: coerceSSAs(ssas) });
  }

  delete(...ssas: SSAInput[]): Promise<CallResponse> {
    return this.call({ verb: Verb.DLET, ssas: coerceSSAs(ssas) });
  }

  sync(): Promise<CallResponse> {
    return this.call({ verb: Verb.SYNC });
  }

  rollback(): Promise<CallResponse> {
    return this.call({ verb: Verb.ROLB });
  }

  async sweep(...ssas: SSAInput[]): Promise<SweepIterator> {
    if (this.isClosed) throw new CladeError("PCB stream closed");
    const req: CallRequest = { verb: Verb.GN, viewName: this.viewName, txId: this.currentTxId, ssas: coerceSSAs(ssas) };
    const payload = encodeCallRequest(req);
    const flags = this.flagsForCall(req) | Flag.StreamSweep;
    await this.stream.write(encodeFrame(Op.DLICall, payload, flags, ++this.reqSeq));
    return new SweepIterator(this.stream);
  }

  async analyze(req: AnalyzeRequest): Promise<AnalyzeResponse> {
    if (this.isClosed) throw new CladeError("PCB stream closed");
    const norm: AnalyzeRequest = {
      ...req,
      viewName: req.viewName || this.viewName,
      txId: req.txId ?? this.currentTxId,
    };
    const payload = encodeAnalyzeRequest(norm);
    let flags = 0;
    if (this.traceEnabled) flags |= Flag.Trace;
    if (norm.verifyParity) flags |= Flag.ParityVerify;
    await this.stream.write(encodeFrame(Op.Analyze, payload, flags, ++this.reqSeq));
    const { header, payload: rp } = await readFrame(this.stream);
    checkFrameError(header, rp);
    return decodeAnalyzeResponse(rp);
  }

  private async loRPC(op: Op, payload: Uint8Array): Promise<LOResponse> {
    if (this.isClosed) throw new CladeError("PCB stream closed");
    await this.stream.write(encodeFrame(op, payload, Flag.None, ++this.reqSeq));
    const { header, payload: rp } = await readFrame(this.stream);
    checkFrameError(header, rp);
    const resp = decodeLOResponse(rp);
    if (resp.txId !== 0n) this.currentTxId = resp.txId;
    if (resp.status !== "") throw new DLIError(resp.status, resp.message);
    return resp;
  }

  async loOpen(space: string, flags = 0, initialData = new Uint8Array(0)): Promise<LOHandle> {
    const resp = await this.loRPC(
      Op.LOOpen,
      encodeLOOpenRequest({ txId: this.currentTxId, space, flags, handle: null, initialData }),
    );
    return resp.handle;
  }

  async loRead(handle: LOHandle, offset: bigint, length: number): Promise<Uint8Array> {
    if (length < 0 || length > MAX_FRAME_PAYLOAD) throw new DLIError("AD", `invalid LORead length ${length}`);
    const resp = await this.loRPC(Op.LORead, encodeLOReadRequest({ txId: this.currentTxId, handle, offset, length }));
    return resp.data;
  }

  async loWrite(handle: LOHandle, offset: bigint, data: Uint8Array): Promise<LOHandle> {
    const resp = await this.loRPC(Op.LOWrite, encodeLOWriteRequest({ txId: this.currentTxId, handle, offset, data }));
    return resp.handle;
  }

  async loStat(handle: LOHandle): Promise<LOHandle> {
    const resp = await this.loRPC(Op.LOStat, encodeLOStatRequest({ txId: this.currentTxId, handle }));
    return resp.handle;
  }

  async close(commit = false): Promise<void> {
    if (this.isClosed) return;
    this.isClosed = true;
    try {
      const payload = encodeClosePCBRequest({ pcbId: this.pcbId, commit });
      await this.stream.write(encodeFrame(Op.ClosePCB, payload, Flag.None, ++this.reqSeq));
      const { header, payload: rp } = await readFrame(this.stream);
      checkFrameError(header, rp);
      const resp = decodeClosePCBResponse(rp);
      if (resp.status !== "") throw new DLIError(resp.status, resp.message);
    } finally {
      this.currentTxId = 0n;
      await this.stream.close();
    }
  }

  async abort(): Promise<void> {
    this.isClosed = true;
    this.currentTxId = 0n;
    await this.stream.reset(1);
  }
}

export interface ConnectOptions {
  clientName?: string;
  clientVersion?: string;
  auth?: AuthRequest;
}

export class CladeClient {
  private readonly transport: QuicTransport;
  private readonly ctrl: BidiStream;
  readonly sessionId: bigint;
  private reqSeq: bigint;
  private closed = false;

  private constructor(transport: QuicTransport, ctrl: BidiStream, sessionId: bigint, reqSeq: bigint) {
    this.transport = transport;
    this.ctrl = ctrl;
    this.sessionId = sessionId;
    this.reqSeq = reqSeq;
  }

  static async fromTransport(transport: QuicTransport, opts: ConnectOptions = {}): Promise<CladeClient> {
    const ctrl = await transport.openStream();
    let seq = 1n;
    const hello = encodeHelloRequest({
      clientName: opts.clientName ?? "cladedb-ts",
      clientVersion: opts.clientVersion ?? "1.0.0",
      features: 1n,
    });
    await ctrl.write(encodeFrame(Op.Hello, hello, Flag.None, seq));
    const { header, payload } = await readFrame(ctrl);
    checkFrameError(header, payload);
    const hResp = decodeHelloResponse(payload);

    if (opts.auth) {
      seq += 1n;
      await ctrl.write(encodeFrame(Op.Auth, encodeAuthRequest(opts.auth), Flag.None, seq));
      const ah = await readFrame(ctrl);
      checkFrameError(ah.header, ah.payload);
      const aResp = decodeAuthResponse(ah.payload);
      if (!aResp.authenticated) {
        await transport.close();
        throw new DLIError("AM", `authentication failed: ${aResp.message}`);
      }
    }

    return new CladeClient(transport, ctrl, hResp.sessionId, seq);
  }

  private async controlRPC(op: Op, payload: Uint8Array): Promise<Uint8Array> {
    if (this.closed) throw new CladeError("client closed");
    this.reqSeq += 1n;
    await this.ctrl.write(encodeFrame(op, payload, Flag.None, this.reqSeq));
    const { header, payload: rp } = await readFrame(this.ctrl);
    checkFrameError(header, rp);
    return rp;
  }

  async applyDDL(ddl: string): Promise<string> {
    const rp = await this.controlRPC(Op.DDL, encodeDDLRequest({ ddl }));
    const resp = decodeDDLResponse(rp);
    if (resp.error || resp.status !== "") throw new DLIError(resp.status || "AD", resp.error);
    return resp.summary;
  }

  async stat(flags = "-a"): Promise<Uint8Array> {
    const rp = await this.controlRPC(Op.Stat, encodeStatRequest({ flags }));
    const resp = decodeStatResponse(rp);
    if (resp.error || resp.status !== "") throw new DLIError(resp.status || "AD", resp.error);
    return resp.payload;
  }

  async bladeAdmin(action: string, args: Record<string, string> = {}): Promise<Uint8Array> {
    const rp = await this.controlRPC(Op.ExtAdmin, encodeExtAdminRequest({ action, args }));
    const resp = decodeExtAdminResponse(rp);
    if (resp.error || resp.status !== "") throw new DLIError(resp.status || "AD", resp.error);
    return resp.payload;
  }

  async reorgAdmin(req: ReorgAdminRequest): Promise<ReorgAdminResponse> {
    const rp = await this.controlRPC(Op.ReorgAdmin, encodeReorgAdminRequest(req));
    return decodeReorgAdminResponse(rp);
  }

  async startOnlineReorg(
    treeName: string,
    opts: { newAnchors?: number; uorSize?: number; paceMs?: number; randomizer?: string } = {},
  ): Promise<Uint8Array> {
    const resp = await this.reorgAdmin({
      action: "start",
      treeName,
      newAnchors: opts.newAnchors ?? 0,
      newRandomizer: opts.randomizer ?? "",
      uorSize: opts.uorSize ?? 0,
      paceMs: opts.paceMs ?? 0,
    });
    if (!resp.ok) throw new DLIError("AD", resp.message || "reorg start failed");
    return resp.data;
  }

  async openPCB(viewName: string, flags = 0): Promise<PCB> {
    if (this.closed) throw new CladeError("client closed");
    const stream = await this.transport.openStream();
    try {
      await stream.write(encodeFrame(Op.OpenPCB, encodeOpenPCBRequest({ viewName, flags }), Flag.None, 1n));
      const { header, payload } = await readFrame(stream);
      checkFrameError(header, payload);
      const resp = decodeOpenPCBResponse(payload);
      if (resp.status !== "") throw new DLIError(resp.status, resp.message);
      return new PCB(stream, resp.pcbId, resp.viewName);
    } catch (err) {
      await stream.close();
      throw err;
    }
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    await this.ctrl.close();
    await this.transport.close();
  }
}
