// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package clade

import (
	"context"
	"fmt"
	"time"

	"github.com/stratum42/cladedb/pkg/dli"
	"github.com/stratum42/cladedb/pkg/wire"
)

// SendCoA sends a live RFC 5176 Change-of-Authorization update on Stream 0
// (e.g., narrowing VIEW/PROCOPT or hot-reloading a Scale license without restart).
func (c *Client) SendCoA(ctx context.Context, req *wire.AAACoARequest) (*wire.AAACoAResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("cladedb: nil AAACoARequest")
	}
	payload, err := wire.EncodeAAACoARequest(req)
	if err != nil {
		return nil, err
	}
	_, rp, err := c.controlRPC(ctx, wire.OpAAACoA, payload)
	if err != nil {
		return nil, err
	}
	return wire.DecodeAAACoAResponse(rp)
}

// SendDisconnect issues an RFC 5176 Packet-of-Disconnect (PoD) to revoke a live
// session or fence a principal immediately.
func (c *Client) SendDisconnect(ctx context.Context, req *wire.AAADisconnectRequest) error {
	if req == nil {
		return fmt.Errorf("cladedb: nil AAADisconnectRequest")
	}
	payload, err := wire.EncodeAAADisconnectRequest(req)
	if err != nil {
		return err
	}
	_, _, err = c.controlRPC(ctx, wire.OpAAADisconnect, payload)
	return err
}

// ResumeSession resumes an authenticated session on a promoted standby node
// using a cluster-synchronized Mirrored Session Ticket over 0-RTT QUIC.
func (c *Client) ResumeSession(ctx context.Context, req *wire.SessionResumeRequest) (*wire.SessionResumeResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("cladedb: nil SessionResumeRequest")
	}
	payload, err := wire.EncodeSessionResumeRequest(req)
	if err != nil {
		return nil, err
	}
	_, rp, err := c.controlRPC(ctx, wire.OpSessionResume, payload)
	if err != nil {
		return nil, err
	}
	return wire.DecodeSessionResumeResponse(rp)
}

// Watchdog sends a lightweight Stream 0 liveness and lock-hold probe.
func (c *Client) Watchdog(ctx context.Context) (*wire.WatchdogProbe, error) {
	payload, err := wire.EncodeWatchdogProbe(&wire.WatchdogProbe{Seq: uint64(time.Now().UnixNano())})
	if err != nil {
		return nil, err
	}
	_, rp, err := c.controlRPC(ctx, wire.OpWatchdog, payload)
	if err != nil {
		return nil, err
	}
	return wire.DecodeWatchdogProbe(rp)
}

// KVOp executes a hierarchical MEMSPACE operation over Stream 0.
func (c *Client) KVOp(ctx context.Context, req *wire.KVOpRequest) (*wire.KVOpResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("cladedb: nil KVOpRequest")
	}
	payload, err := wire.EncodeKVOpRequest(req)
	if err != nil {
		return nil, err
	}
	_, rp, err := c.controlRPC(ctx, wire.OpKVOp, payload)
	if err != nil {
		return nil, err
	}
	return wire.DecodeKVOpResponse(rp)
}

// KVSet writes an ephemeral value at hierarchical path with optional TTL and NX.
func (c *Client) KVSet(ctx context.Context, space, path string, value []byte, ttl time.Duration, nx bool) (bool, error) {
	resp, err := c.KVOp(ctx, &wire.KVOpRequest{
		Space: space,
		Op:    "SET",
		Path:  path,
		Value: value,
		TTLMS: ttl.Milliseconds(),
		NX:    nx,
	})
	if err != nil {
		return false, err
	}
	if resp.Error != "" {
		return false, fmt.Errorf("cladedb: kv set: %s", resp.Error)
	}
	return resp.OK, nil
}

// KVGet fetches a live ephemeral entry at hierarchical path.
func (c *Client) KVGet(ctx context.Context, space, path string) (*wire.KVEntryWire, bool, error) {
	resp, err := c.KVOp(ctx, &wire.KVOpRequest{
		Space: space,
		Op:    "GET",
		Path:  path,
	})
	if err != nil {
		return nil, false, err
	}
	if resp.Error != "" {
		return nil, false, fmt.Errorf("cladedb: kv get: %s", resp.Error)
	}
	return resp.Entry, resp.Found, nil
}

// KVDelete atomically deletes path and its entire descendant subtree.
func (c *Client) KVDelete(ctx context.Context, space, path string) (int, error) {
	resp, err := c.KVOp(ctx, &wire.KVOpRequest{
		Space: space,
		Op:    "DEL",
		Path:  path,
	})
	if err != nil {
		return 0, err
	}
	if resp.Error != "" {
		return 0, fmt.Errorf("cladedb: kv del: %s", resp.Error)
	}
	return resp.Deleted, nil
}

// KVIncrInt64 atomically increments an int64 counter in MEMSPACE.
func (c *Client) KVIncrInt64(ctx context.Context, space, path string, delta int64, ttl time.Duration) (int64, error) {
	resp, err := c.KVOp(ctx, &wire.KVOpRequest{
		Space:    space,
		Op:       "INCR",
		Path:     path,
		IntDelta: delta,
		TTLMS:    ttl.Milliseconds(),
	})
	if err != nil {
		return 0, err
	}
	if resp.Error != "" {
		return 0, fmt.Errorf("cladedb: kv incr: %s", resp.Error)
	}
	return resp.Int64Val, nil
}

// KVIncrDec128 atomically adds an exact IEEE 754-2008 DEC128 decimal delta in MEMSPACE.
func (c *Client) KVIncrDec128(ctx context.Context, space, path, deltaStr string, ttl time.Duration) (string, error) {
	resp, err := c.KVOp(ctx, &wire.KVOpRequest{
		Space:    space,
		Op:       "INCR_DEC128",
		Path:     path,
		DecDelta: deltaStr,
		TTLMS:    ttl.Milliseconds(),
	})
	if err != nil {
		return "", err
	}
	if resp.Error != "" {
		return "", fmt.Errorf("cladedb: kv incr_dec128: %s", resp.Error)
	}
	return resp.Dec128Val, nil
}

// KVIncrDec128WithCap atomically adds deltaStr only if the resulting exact DEC128
// total stays <= capStr (penny-exact spend/velocity cap without Redis float drift).
func (c *Client) KVIncrDec128WithCap(ctx context.Context, space, path, deltaStr, capStr string, ttl time.Duration) (newVal string, allowed bool, err error) {
	resp, err := c.KVOp(ctx, &wire.KVOpRequest{
		Space:    space,
		Op:       "INCR_DEC128_CAP",
		Path:     path,
		DecDelta: deltaStr,
		DecCap:   capStr,
		TTLMS:    ttl.Milliseconds(),
	})
	if err != nil {
		return "", false, err
	}
	if resp.Error != "" {
		return "", false, fmt.Errorf("cladedb: kv incr_dec128_cap: %s", resp.Error)
	}
	return resp.Dec128Val, resp.Allowed, nil
}

// KVAcquireLease attempts to acquire a fenced ephemeral lease at path.
func (c *Client) KVAcquireLease(ctx context.Context, space, path, owner string, ttl time.Duration) (fenceToken uint64, acquired bool, err error) {
	resp, err := c.KVOp(ctx, &wire.KVOpRequest{
		Space: space,
		Op:    "LEASE_ACQUIRE",
		Path:  path,
		Owner: owner,
		TTLMS: ttl.Milliseconds(),
	})
	if err != nil {
		return 0, false, err
	}
	if resp.Error != "" {
		return 0, false, fmt.Errorf("cladedb: kv lease acquire: %s", resp.Error)
	}
	return resp.FenceToken, resp.OK, nil
}

// KVRenewLease renews an active ephemeral lease matching owner and fenceToken.
func (c *Client) KVRenewLease(ctx context.Context, space, path, owner string, fenceToken uint64, ttl time.Duration) (bool, error) {
	resp, err := c.KVOp(ctx, &wire.KVOpRequest{
		Space:      space,
		Op:         "LEASE_RENEW",
		Path:       path,
		Owner:      owner,
		FenceToken: fenceToken,
		TTLMS:      ttl.Milliseconds(),
	})
	if err != nil {
		return false, err
	}
	if resp.Error != "" {
		return false, fmt.Errorf("cladedb: kv lease renew: %s", resp.Error)
	}
	return resp.OK, nil
}

// KVReleaseLease releases an ephemeral lease matching owner and fenceToken.
func (c *Client) KVReleaseLease(ctx context.Context, space, path, owner string, fenceToken uint64) (bool, error) {
	resp, err := c.KVOp(ctx, &wire.KVOpRequest{
		Space:      space,
		Op:         "LEASE_RELEASE",
		Path:       path,
		Owner:      owner,
		FenceToken: fenceToken,
	})
	if err != nil {
		return false, err
	}
	if resp.Error != "" {
		return false, fmt.Errorf("cladedb: kv lease release: %s", resp.Error)
	}
	return resp.OK, nil
}

// Burst executes a pipelined multi-call DL/I batch in a single QUIC frame
// (packet-burst) returning individual responses and a compact success bitmap.
func (p *PCB) Burst(ctx context.Context, calls []*dli.CallRequest, stopOnError bool) (*wire.DLIBurstResponse, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed.Load() {
		return nil, ErrPCBClosed
	}
	norm := make([]*dli.CallRequest, len(calls))
	for i, c := range calls {
		if c == nil {
			continue
		}
		cp := *c
		if cp.ViewName == "" {
			cp.ViewName = p.viewName
		}
		if cp.TxID == 0 {
			cp.TxID = p.txID.Load()
		}
		norm[i] = &cp
	}
	payload, err := wire.EncodeDLIBurstRequest(&wire.DLIBurstRequest{
		StopOnError: stopOnError,
		Calls:       norm,
	})
	if err != nil {
		return nil, err
	}
	reqID := p.reqSeq.Add(1)
	if _, err := wire.WriteFrame(p.stream, wire.NewHeader(wire.OpDLIBurst, 0, reqID, 0), payload); err != nil {
		return nil, err
	}
	h, rp, err := readFrameWithContext(ctx, p.stream)
	if err != nil {
		return nil, err
	}
	if err := checkFrameError(h, rp); err != nil {
		return nil, err
	}
	resp, err := wire.DecodeDLIBurstResponse(rp)
	if err != nil {
		return nil, err
	}
	for _, cr := range resp.Responses {
		if cr != nil && cr.TxID != 0 {
			p.txID.Store(cr.TxID)
		}
	}
	return resp, nil
}
