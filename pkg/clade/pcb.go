// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package clade

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/quic-go/quic-go"
	"github.com/stratum42/cladedb/pkg/dli"
	"github.com/stratum42/cladedb/pkg/wire"
)

// PCB represents one stateful hierarchical cursor and Unit of Work bound 1:1
// to a dedicated bidirectional QUIC stream on a Client connection.
type PCB struct {
	client   *Client
	stream   *quic.Stream
	pcbID    uint64
	viewName string

	mu     sync.Mutex
	txID   atomic.Uint64
	reqSeq atomic.Uint64
	trace  atomic.Bool
	closed atomic.Bool
}

// PCBID returns the server-assigned identifier for this PCB stream.
func (p *PCB) PCBID() uint64 { return p.pcbID }

// ViewName returns the VIEW name this PCB is sensitized against.
func (p *PCB) ViewName() string { return p.viewName }

// TxID returns the active Unit of Work ID on this PCB, or 0 if none is open.
func (p *PCB) TxID() uint64 { return p.txID.Load() }

// Closed reports whether this PCB stream has been closed or aborted.
func (p *PCB) Closed() bool { return p.closed.Load() }

// WithTrace toggles per-call execution tracing (wire.FlagTrace). Passing no
// arguments enables tracing; passing false disables it.
func (p *PCB) WithTrace(enabled ...bool) *PCB {
	v := true
	if len(enabled) > 0 {
		v = enabled[0]
	}
	p.trace.Store(v)
	return p
}

// TraceEnabled reports whether wire.FlagTrace is enabled on this PCB.
func (p *PCB) TraceEnabled() bool {
	return p.trace.Load()
}

// GetUnique executes DL/I GU (Get Unique) using the supplied SSAs.
func (p *PCB) GetUnique(ctx context.Context, ssas ...*SSABuilder) (*dli.CallResponse, error) {
	return p.callVerb(ctx, dli.VerbGU, "", nil, ssas)
}

// GetNext executes DL/I GN (Get Next) from the current cursor position.
func (p *PCB) GetNext(ctx context.Context, ssas ...*SSABuilder) (*dli.CallResponse, error) {
	return p.callVerb(ctx, dli.VerbGN, "", nil, ssas)
}

// GetNextInParent executes DL/I GNP (Get Next within Parent).
func (p *PCB) GetNextInParent(ctx context.Context, ssas ...*SSABuilder) (*dli.CallResponse, error) {
	return p.callVerb(ctx, dli.VerbGNP, "", nil, ssas)
}

// GetHoldUnique executes DL/I GHU (Get Hold Unique), acquiring an exclusive
// hold lock for a subsequent Replace or Delete.
func (p *PCB) GetHoldUnique(ctx context.Context, ssas ...*SSABuilder) (*dli.CallResponse, error) {
	return p.callVerb(ctx, dli.VerbGHU, "", nil, ssas)
}

// GetHoldNext executes DL/I GHN (Get Hold Next).
func (p *PCB) GetHoldNext(ctx context.Context, ssas ...*SSABuilder) (*dli.CallResponse, error) {
	return p.callVerb(ctx, dli.VerbGHN, "", nil, ssas)
}

// GetHoldNextInParent executes DL/I GHNP (Get Hold Next within Parent).
func (p *PCB) GetHoldNextInParent(ctx context.Context, ssas ...*SSABuilder) (*dli.CallResponse, error) {
	return p.callVerb(ctx, dli.VerbGHNP, "", nil, ssas)
}

// Insert executes DL/I ISRT for seg with field values and optional ancestor SSAs.
func (p *PCB) Insert(ctx context.Context, seg string, fields map[string]any, ssas ...*SSABuilder) (*dli.CallResponse, error) {
	return p.callVerb(ctx, dli.VerbISRT, seg, fields, ssas)
}

// InsertPath executes a *D Path Call DL/I ISRT inserting a multi-level lineage
// in a single round-trip.
func (p *PCB) InsertPath(ctx context.Context, pathData []dli.SegmentData, ssas ...*SSABuilder) (*dli.CallResponse, error) {
	req := &dli.CallRequest{
		Verb:     dli.VerbISRT,
		ViewName: p.viewName,
		TxID:     p.txID.Load(),
		SSAs:     buildSSAs(ssas),
		PathData: pathData,
	}
	return p.Call(ctx, req)
}

// Replace executes DL/I REPL against the currently held segment.
func (p *PCB) Replace(ctx context.Context, fields map[string]any, ssas ...*SSABuilder) (*dli.CallResponse, error) {
	return p.callVerb(ctx, dli.VerbREPL, "", fields, ssas)
}

// Delete executes DL/I DLET against the currently held segment.
func (p *PCB) Delete(ctx context.Context, ssas ...*SSABuilder) (*dli.CallResponse, error) {
	return p.callVerb(ctx, dli.VerbDLET, "", nil, ssas)
}

// Sync commits the active Unit of Work on this PCB (DL/I SYNC).
func (p *PCB) Sync(ctx context.Context) (*dli.CallResponse, error) {
	return p.callVerb(ctx, dli.VerbSYNC, "", nil, nil)
}

// Rollback aborts the active Unit of Work on this PCB (DL/I ROLB).
func (p *PCB) Rollback(ctx context.Context) (*dli.CallResponse, error) {
	return p.callVerb(ctx, dli.VerbROLB, "", nil, nil)
}

func (p *PCB) callVerb(ctx context.Context, verb dli.Verb, seg string, fields map[string]any, ssas []*SSABuilder) (*dli.CallResponse, error) {
	req := &dli.CallRequest{
		Verb:     verb,
		ViewName: p.viewName,
		TxID:     p.txID.Load(),
		SSAs:     buildSSAs(ssas),
		Segment:  seg,
		Fields:   fields,
	}
	return p.Call(ctx, req)
}

// Call sends an arbitrary dli.CallRequest over this PCB's QUIC stream using an
// automatically generated monotonic ReqID.
func (p *PCB) Call(ctx context.Context, req *dli.CallRequest) (*dli.CallResponse, error) {
	reqID := p.reqSeq.Add(1)
	return p.CallWithReqID(ctx, reqID, req)
}

// CallWithReqID sends req using an explicit ReqID, enabling deterministic
// client-side idempotent retry against the server's (uowID, reqID) replay cache.
func (p *PCB) CallWithReqID(ctx context.Context, reqID uint64, req *dli.CallRequest) (*dli.CallResponse, error) {
	if req == nil {
		return nil, dli.NewError(dli.StatusAD, "nil CallRequest")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed.Load() {
		return nil, ErrPCBClosed
	}

	reqCopy := *req
	if reqCopy.ViewName == "" {
		reqCopy.ViewName = p.viewName
	}
	if reqCopy.TxID == 0 {
		reqCopy.TxID = p.txID.Load()
	}

	payload, err := wire.EncodeCallRequest(&reqCopy)
	if err != nil {
		return nil, err
	}
	flags := p.flagsForCall(&reqCopy)
	if _, err := wire.WriteFrame(p.stream, wire.NewHeader(wire.OpDLICall, flags, reqID, 0), payload); err != nil {
		return nil, err
	}
	h, rp, err := readFrameWithContext(ctx, p.stream)
	if err != nil {
		return nil, err
	}
	if err := checkFrameError(h, rp); err != nil {
		return nil, err
	}
	resp, err := wire.DecodeCallResponse(rp)
	if err != nil {
		return nil, err
	}
	if reqCopy.Verb == dli.VerbSYNC || reqCopy.Verb == dli.VerbROLB {
		if resp.Status.OK() {
			p.txID.Store(0)
		}
	} else if resp.TxID != 0 {
		p.txID.Store(resp.TxID)
	}
	return resp, nil
}

func (p *PCB) flagsForCall(req *dli.CallRequest) uint8 {
	var flags uint8
	if p.trace.Load() {
		flags |= wire.FlagTrace
	}
	if len(req.PathData) > 0 {
		flags |= wire.FlagPathCall
	} else {
		for _, s := range req.SSAs {
			if s.Cmds.Has(dli.CmdPathCall) {
				flags |= wire.FlagPathCall
				break
			}
		}
	}
	return flags
}

// Sweep opens a pull-driven streaming GN cursor over QUIC with native stream
// flow-control backpressure. Callers must iterate via Next() and defer Close().
func (p *PCB) Sweep(ctx context.Context, ssas ...*SSABuilder) (*SweepIterator, error) {
	return p.SweepCall(ctx, &dli.CallRequest{
		Verb:     dli.VerbGN,
		ViewName: p.viewName,
		TxID:     p.txID.Load(),
		SSAs:     buildSSAs(ssas),
	})
}

// SweepInParent opens a pull-driven streaming GNP cursor over QUIC.
func (p *PCB) SweepInParent(ctx context.Context, ssas ...*SSABuilder) (*SweepIterator, error) {
	return p.SweepCall(ctx, &dli.CallRequest{
		Verb:     dli.VerbGNP,
		ViewName: p.viewName,
		TxID:     p.txID.Load(),
		SSAs:     buildSSAs(ssas),
	})
}

// SweepCall opens a pull-driven streaming sweep for an arbitrary CallRequest.
func (p *PCB) SweepCall(ctx context.Context, req *dli.CallRequest) (*SweepIterator, error) {
	if req == nil {
		return nil, dli.NewError(dli.StatusAD, "nil CallRequest")
	}
	p.mu.Lock()
	if p.closed.Load() {
		p.mu.Unlock()
		return nil, ErrPCBClosed
	}

	reqCopy := *req
	if reqCopy.ViewName == "" {
		reqCopy.ViewName = p.viewName
	}
	if reqCopy.TxID == 0 {
		reqCopy.TxID = p.txID.Load()
	}
	payload, err := wire.EncodeCallRequest(&reqCopy)
	if err != nil {
		p.mu.Unlock()
		return nil, err
	}
	reqID := p.reqSeq.Add(1)
	flags := p.flagsForCall(&reqCopy) | wire.FlagStreamSweep
	if _, err := wire.WriteFrame(p.stream, wire.NewHeader(wire.OpDLICall, flags, reqID, 0), payload); err != nil {
		p.mu.Unlock()
		return nil, err
	}
	return &SweepIterator{
		pcb:   p,
		ctx:   ctx,
		reqID: reqID,
	}, nil
}

// SweepIterator streams DL/I chunks directly from the QUIC stream, applying
// native QUIC receive-window backpressure until Next() consumes each chunk.
type SweepIterator struct {
	pcb   *PCB
	ctx   context.Context
	reqID uint64

	cur  *dli.CallResponse
	err  error
	done bool
}

// Next reads the next streamed segment chunk. It returns false when the stream
// reaches FlagEndOfStream or encounters an error (inspect via Err()).
func (it *SweepIterator) Next() bool {
	if it.done {
		return false
	}
	h, rp, err := readFrameWithContext(it.ctx, it.pcb.stream)
	if err != nil {
		it.err = err
		it.finish(true)
		return false
	}
	if h.HasFlag(wire.FlagEndOfStream) {
		if h.HasFlag(wire.FlagError) {
			it.err = checkFrameError(h, rp)
		}
		it.finish(false)
		return false
	}
	if err := checkFrameError(h, rp); err != nil {
		it.err = err
		it.finish(false)
		return false
	}
	if h.Op != wire.OpDLISweepChunk {
		it.err = fmt.Errorf("cladedb: unexpected frame %s during sweep", h.Op)
		it.finish(true)
		return false
	}
	resp, err := wire.DecodeCallResponse(rp)
	if err != nil {
		it.err = err
		it.finish(true)
		return false
	}
	it.cur = resp
	return true
}

// Response returns the most recent streamed CallResponse.
func (it *SweepIterator) Response() *dli.CallResponse {
	return it.cur
}

// Segment returns the SegmentData from the most recent streamed chunk, if any.
func (it *SweepIterator) Segment() *dli.SegmentData {
	if it.cur == nil {
		return nil
	}
	return it.cur.Segment
}

// Err returns the terminal error encountered during iteration, if any.
func (it *SweepIterator) Err() error {
	return it.err
}

// Close releases the sweep cursor. If closed early before FlagEndOfStream, it
// cancels the QUIC stream immediately via STOP_SENDING so the server stops
// emitting chunks without wasting bandwidth.
func (it *SweepIterator) Close() error {
	if it.done {
		return nil
	}
	it.finish(true)
	return nil
}

func (it *SweepIterator) finish(abortStream bool) {
	if it.done {
		return
	}
	it.done = true
	if abortStream {
		it.pcb.closed.Store(true)
		it.pcb.stream.CancelRead(0)
		it.pcb.stream.CancelWrite(0)
	}
	it.pcb.mu.Unlock()
}

// LOOpen opens or creates a Smart Large Object in space and returns its handle.
func (p *PCB) LOOpen(ctx context.Context, space string, flags uint16, initialData []byte) (dli.LOHandle, error) {
	reqP, err := wire.EncodeLOOpenRequest(&wire.LOOpenRequest{
		TxID:        p.txID.Load(),
		Space:       space,
		Flags:       flags,
		InitialData: initialData,
	})
	if err != nil {
		return dli.LOHandle{}, err
	}
	resp, err := p.loRPC(ctx, wire.OpLOOpen, reqP)
	if err != nil {
		return dli.LOHandle{}, err
	}
	return resp.Handle, nil
}

// LORead reads up to length bytes from Smart Large Object h starting at offset.
func (p *PCB) LORead(ctx context.Context, h dli.LOHandle, offset int64, length int) ([]byte, error) {
	if length < 0 || uint64(length) > uint64(wire.MaxFramePayload) {
		return nil, dli.NewError(dli.StatusAD, fmt.Sprintf("invalid LORead length %d", length))
	}
	reqP, err := wire.EncodeLOReadRequest(&wire.LOReadRequest{
		TxID:   p.txID.Load(),
		Handle: h,
		Offset: offset,
		Length: uint32(length),
	})
	if err != nil {
		return nil, err
	}
	resp, err := p.loRPC(ctx, wire.OpLORead, reqP)
	if err != nil {
		return nil, err
	}
	return resp.Data, nil
}

// LOWrite writes data into Smart Large Object h at offset and returns the
// updated handle (reflecting copy-on-write or new size/generation).
func (p *PCB) LOWrite(ctx context.Context, h dli.LOHandle, offset int64, data []byte) (dli.LOHandle, error) {
	reqP, err := wire.EncodeLOWriteRequest(&wire.LOWriteRequest{
		TxID:   p.txID.Load(),
		Handle: h,
		Offset: offset,
		Data:   data,
	})
	if err != nil {
		return dli.LOHandle{}, err
	}
	resp, err := p.loRPC(ctx, wire.OpLOWrite, reqP)
	if err != nil {
		return dli.LOHandle{}, err
	}
	return resp.Handle, nil
}

// LOStat retrieves current Smart Large Object metadata for h.
func (p *PCB) LOStat(ctx context.Context, h dli.LOHandle) (dli.LOHandle, error) {
	reqP, err := wire.EncodeLOStatRequest(&wire.LOStatRequest{
		TxID:   p.txID.Load(),
		Handle: h,
	})
	if err != nil {
		return dli.LOHandle{}, err
	}
	resp, err := p.loRPC(ctx, wire.OpLOStat, reqP)
	if err != nil {
		return dli.LOHandle{}, err
	}
	return resp.Handle, nil
}

func (p *PCB) loRPC(ctx context.Context, op wire.Op, payload []byte) (*wire.LOResponse, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed.Load() {
		return nil, ErrPCBClosed
	}
	reqID := p.reqSeq.Add(1)
	if _, err := wire.WriteFrame(p.stream, wire.NewHeader(op, 0, reqID, 0), payload); err != nil {
		return nil, err
	}
	h, rp, err := readFrameWithContext(ctx, p.stream)
	if err != nil {
		return nil, err
	}
	if err := checkFrameError(h, rp); err != nil {
		return nil, err
	}
	resp, err := wire.DecodeLOResponse(rp)
	if err != nil {
		return nil, err
	}
	if resp.TxID != 0 {
		p.txID.Store(resp.TxID)
	}
	if !resp.Status.OK() {
		return nil, dli.NewError(resp.Status, resp.Message)
	}
	return resp, nil
}

// Close sends OpClosePCB (rolling back any uncommitted UOW) and closes the
// underlying bidirectional QUIC stream cleanly.
func (p *PCB) Close(ctx context.Context) error {
	return p.closeWithMode(ctx, false)
}

// CloseCommit sends OpClosePCB with Commit=true (committing any open UOW) and
// closes the underlying bidirectional QUIC stream cleanly.
func (p *PCB) CloseCommit(ctx context.Context) error {
	return p.closeWithMode(ctx, true)
}

func (p *PCB) closeWithMode(ctx context.Context, commit bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed.Swap(true) {
		return nil
	}
	defer func() {
		_ = p.stream.Close()
		p.txID.Store(0)
	}()

	reqP, err := wire.EncodeClosePCBRequest(&wire.ClosePCBRequest{
		PCBID:  p.pcbID,
		Commit: commit,
	})
	if err != nil {
		return err
	}
	reqID := p.reqSeq.Add(1)
	if _, err := wire.WriteFrame(p.stream, wire.NewHeader(wire.OpClosePCB, 0, reqID, 0), reqP); err != nil {
		return err
	}
	h, rp, err := readFrameWithContext(ctx, p.stream)
	if err != nil {
		return err
	}
	if err := checkFrameError(h, rp); err != nil {
		return err
	}
	resp, err := wire.DecodeClosePCBResponse(rp)
	if err != nil {
		return err
	}
	if !resp.Status.OK() {
		return dli.NewError(resp.Status, resp.Message)
	}
	return nil
}

// Abort immediately resets the bidirectional QUIC stream (RESET_STREAM +
// STOP_SENDING), triggering guaranteed server-side AbortPCB rollback if a UOW
// is open.
func (p *PCB) Abort() error {
	p.closed.Store(true)
	p.txID.Store(0)
	p.stream.CancelWrite(1)
	p.stream.CancelRead(1)
	return nil
}
