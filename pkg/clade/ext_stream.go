// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package clade

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/stratum42/cladedb/pkg/dli"
	"github.com/stratum42/cladedb/pkg/wire"
)

// ErrExtStreamClosed is returned when an operation is attempted on a closed
// extension stream.
var ErrExtStreamClosed = errors.New("cladedb: extension stream closed")

// ExtInitPayloadMetaKey is the OpenExtStreamRequest.Metadata key carrying an
// optional base64-encoded initial payload supplied to OpenExtStream.
const ExtInitPayloadMetaKey = "init_payload_b64"

// ExtStream represents one multiplexed bidirectional extension stream opened
// via wire.OpOpenExtStream (0x18) on an authenticated "cladedb-dli/1" QUIC
// session, exchanging framed wire.OpExtFrame (0x19) messages.
type ExtStream struct {
	client   *Client
	stream   *quic.Stream
	streamID uint64
	protocol string
	metadata map[string]string

	mu     sync.Mutex
	reqSeq atomic.Uint64
	closed atomic.Bool
}

// OpenExtStream opens a bidirectional extension stream for extName on an
// authenticated "cladedb-dli/1" QUIC session. If initPayload is non-empty, it
// is attached as standard RFC 4648 base64 under Metadata[ExtInitPayloadMetaKey].
func (c *Client) OpenExtStream(ctx context.Context, extName string, initPayload []byte) (*ExtStream, error) {
	extName = strings.TrimSpace(extName)
	if extName == "" {
		return nil, dli.NewError(dli.StatusAD, "cladedb: empty extension stream protocol")
	}
	req := &wire.OpenExtStreamRequest{
		Protocol: extName,
	}
	if len(initPayload) > 0 {
		req.Metadata = map[string]string{
			ExtInitPayloadMetaKey: base64.StdEncoding.EncodeToString(initPayload),
		}
	}
	return c.OpenExtStreamRequest(ctx, req)
}

// OpenExtStreamRequest opens a bidirectional extension stream using an explicit
// wire.OpenExtStreamRequest (supporting custom ViewName, Flags, and Metadata).
func (c *Client) OpenExtStreamRequest(ctx context.Context, req *wire.OpenExtStreamRequest) (*ExtStream, error) {
	if req == nil || strings.TrimSpace(req.Protocol) == "" {
		return nil, dli.NewError(dli.StatusAD, "cladedb: empty extension stream protocol")
	}
	pc, err := c.pickSlot(ctx)
	if err != nil {
		return nil, err
	}

	openOnce := func() (*ExtStream, error) {
		pc.mu.Lock()
		conn := pc.conn
		pc.mu.Unlock()
		if conn == nil {
			return nil, ErrClientClosed
		}
		es, err := openExtStreamOnConn(ctx, c, conn, req)
		if err != nil {
			return nil, err
		}
		return es, nil
	}

	es, err := openOnce()
	if err != nil && c.cfg.autoReconnect && ctx.Err() == nil {
		var redir *RedirectError
		var dliErr *dli.Error
		if !errors.As(err, &redir) && !errors.As(err, &dliErr) {
			pc.mu.Lock()
			if rerr := c.connectSlot(ctx, pc); rerr == nil {
				pc.mu.Unlock()
				return openOnce()
			}
			pc.mu.Unlock()
		}
	}
	return es, err
}

// OpenExtStreamOnConn opens a bidirectional extension stream (OpOpenExtStream)
// directly on an existing authenticated "cladedb-dli/1" *quic.Conn whose
// Stream 0 control handshake has already been opened.
func OpenExtStreamOnConn(ctx context.Context, conn *quic.Conn, extName string, initPayload []byte) (*ExtStream, error) {
	extName = strings.TrimSpace(extName)
	if conn == nil {
		return nil, ErrClientClosed
	}
	if extName == "" {
		return nil, dli.NewError(dli.StatusAD, "cladedb: empty extension stream protocol")
	}
	req := &wire.OpenExtStreamRequest{
		Protocol: extName,
	}
	if len(initPayload) > 0 {
		req.Metadata = map[string]string{
			ExtInitPayloadMetaKey: base64.StdEncoding.EncodeToString(initPayload),
		}
	}
	return openExtStreamOnConn(ctx, nil, conn, req)
}

func openExtStreamOnConn(ctx context.Context, cli *Client, conn *quic.Conn, req *wire.OpenExtStreamRequest) (*ExtStream, error) {
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	reqPayload, err := wire.EncodeOpenExtStreamRequest(req)
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	if _, err := writeFrameWithContext(ctx, st, wire.NewHeader(wire.OpOpenExtStream, 0, 1, 0), reqPayload); err != nil {
		_ = st.Close()
		return nil, err
	}
	h, rp, err := readFrameWithContext(ctx, st)
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	if h.Op == wire.OpHARedirect {
		_ = st.Close()
		redir, derr := wire.DecodeHARedirect(rp)
		if derr != nil {
			return nil, derr
		}
		return nil, &RedirectError{LeaderAddr: redir.LeaderAddr, Epoch: redir.Epoch, Reason: redir.Reason}
	}

	// Note: netvp.serveExtStream encodes unknown-protocol rejections as
	// OpenExtStreamResponse with FlagError, while unauthenticated/decode errors
	// use wire.ErrorPayload with FlagError. Handle both cleanly.
	resp, decErr := wire.DecodeOpenExtStreamResponse(rp)
	if decErr != nil {
		_ = st.Close()
		if ferr := checkFrameError(h, rp); ferr != nil {
			return nil, ferr
		}
		return nil, decErr
	}
	if !resp.Status.OK() {
		_ = st.Close()
		return nil, dli.NewError(resp.Status, resp.Message)
	}
	if h.HasFlag(wire.FlagError) {
		_ = st.Close()
		msg := resp.Message
		if msg == "" {
			msg = "extension stream open rejected"
		}
		return nil, dli.NewError(dli.StatusAD, msg)
	}

	var metaCopy map[string]string
	if len(resp.Metadata) > 0 {
		metaCopy = make(map[string]string, len(resp.Metadata))
		for k, v := range resp.Metadata {
			metaCopy[k] = v
		}
	}
	es := &ExtStream{
		client:   cli,
		stream:   st,
		streamID: resp.StreamID,
		protocol: resp.Protocol,
		metadata: metaCopy,
	}
	es.reqSeq.Store(1)
	return es, nil
}

// StreamID returns the server-assigned identifier for this extension stream.
func (s *ExtStream) StreamID() uint64 { return s.streamID }

// Protocol returns the negotiated extension stream protocol name.
func (s *ExtStream) Protocol() string { return s.protocol }

// Metadata returns a defensive copy of any response metadata returned by the
// server during OpOpenExtStream.
func (s *ExtStream) Metadata() map[string]string {
	if len(s.metadata) == 0 {
		return nil
	}
	cp := make(map[string]string, len(s.metadata))
	for k, v := range s.metadata {
		cp[k] = v
	}
	return cp
}

// Closed reports whether this extension stream has been closed or aborted.
func (s *ExtStream) Closed() bool { return s.closed.Load() }

// Exchange sends one OpExtFrame (0x19) carrying req bytes and waits for the
// peer's OpExtFrame response payload bytes.
func (s *ExtStream) Exchange(ctx context.Context, req []byte) ([]byte, error) {
	resp, err := s.ExchangeFrame(ctx, &wire.ExtFramePayload{
		Kind: 1,
		Data: req,
	})
	if err != nil {
		return nil, err
	}
	return resp.Data, nil
}

// ExchangeFrame sends an explicit wire.ExtFramePayload (preserving Kind and
// Flags) over OpExtFrame (0x19) and returns the decoded response frame.
func (s *ExtStream) ExchangeFrame(ctx context.Context, frame *wire.ExtFramePayload) (*wire.ExtFramePayload, error) {
	if frame == nil {
		return nil, dli.NewError(dli.StatusAD, "cladedb: nil ExtFramePayload")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return nil, ErrExtStreamClosed
	}

	payload, err := wire.EncodeExtFramePayload(frame)
	if err != nil {
		return nil, err
	}
	reqID := s.reqSeq.Add(1)
	if _, err := writeFrameWithContext(ctx, s.stream, wire.NewHeader(wire.OpExtFrame, 0, reqID, 0), payload); err != nil {
		return nil, err
	}
	h, rp, err := readFrameWithContext(ctx, s.stream)
	if err != nil {
		return nil, err
	}
	if err := checkFrameError(h, rp); err != nil {
		return nil, err
	}
	if h.Op != wire.OpExtFrame {
		return nil, fmt.Errorf("cladedb: expected EXT_FRAME response on %q, got %s", s.protocol, h.Op)
	}
	return wire.DecodeExtFramePayload(rp)
}

// Close closes the extension stream cleanly (FIN on write side, STOP_SENDING
// on read side), allowing the server handler to exit and run cleanup.
func (s *ExtStream) Close() error {
	if s.closed.Swap(true) {
		return nil
	}
	s.stream.CancelRead(0)
	return s.stream.Close()
}

// Abort immediately resets both halves of the QUIC stream (RESET_STREAM +
// STOP_SENDING), triggering server-side automatic UOW abort cleanup.
func (s *ExtStream) Abort() error {
	s.closed.Store(true)
	s.stream.CancelWrite(1)
	s.stream.CancelRead(1)
	return nil
}

func writeFrameWithContext(ctx context.Context, st *quic.Stream, h wire.Header, payload []byte) (int, error) {
	if dl, ok := ctx.Deadline(); ok {
		_ = st.SetWriteDeadline(dl)
		defer func() { _ = st.SetWriteDeadline(time.Time{}) }()
	}
	if ctx.Done() != nil {
		stop := context.AfterFunc(ctx, func() {
			_ = st.SetWriteDeadline(time.Now())
		})
		defer stop()
	}
	n, err := wire.WriteFrame(st, h, payload)
	if err != nil && ctx.Err() != nil {
		return n, ctx.Err()
	}
	return n, err
}
