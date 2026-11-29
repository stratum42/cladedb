// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package clade

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/stratum42/cladedb/pkg/dli"
	"github.com/stratum42/cladedb/pkg/wire"
)

// Client errors.
var (
	ErrClientClosed = errors.New("cladedb: client closed")
	ErrPCBClosed    = errors.New("cladedb: PCB stream closed")
)

// RedirectError is returned when a standby claded node responds with OpHARedirect.
type RedirectError struct {
	LeaderAddr string
	Epoch      uint64
	Reason     string
}

func (e *RedirectError) Error() string {
	return fmt.Sprintf("cladedb: HA redirect to %s (epoch=%d): %s", e.LeaderAddr, e.Epoch, e.Reason)
}

type dialConfig struct {
	tlsConfig     *tls.Config
	quicConfig    *quic.Config
	clientName    string
	clientVersion string
	auth          *wire.AuthRequest
	poolSize      int
	autoReconnect bool
	use0RTT       bool
}

// DialOption customizes Dial behavior.
type DialOption func(*dialConfig)

// WithTLSConfig configures a custom TLS 1.3 configuration (e.g. mTLS or private CA).
func WithTLSConfig(cfg *tls.Config) DialOption {
	return func(c *dialConfig) {
		if cfg != nil {
			c.tlsConfig = cfg.Clone()
		}
	}
}

// WithInsecureDevTLS configures TLS 1.3 with InsecureSkipVerify for local/dev clusters.
func WithInsecureDevTLS() DialOption {
	return func(c *dialConfig) {
		c.tlsConfig = &tls.Config{
			MinVersion:         tls.VersionTLS13,
			NextProtos:         []string{wire.ALPN},
			InsecureSkipVerify: true, // dev/loopback only
			ClientSessionCache: tls.NewLRUClientSessionCache(64),
		}
	}
}

// WithQUICConfig configures custom QUIC transport parameters.
func WithQUICConfig(cfg *quic.Config) DialOption {
	return func(c *dialConfig) {
		if cfg != nil {
			c.quicConfig = cfg.Clone()
		}
	}
}

// WithClientName sets the logical client identifier sent in OpHello.
func WithClientName(name, version string) DialOption {
	return func(c *dialConfig) {
		c.clientName = name
		c.clientVersion = version
	}
}

// WithAuth sends an explicit OpAuth frame on Stream 0 right after OpHello.
func WithAuth(mechanism, principal string, token []byte) DialOption {
	return func(c *dialConfig) {
		cp := make([]byte, len(token))
		copy(cp, token)
		c.auth = &wire.AuthRequest{
			Mechanism: mechanism,
			Principal: principal,
			Token:     cp,
		}
	}
}

// WithPoolSize configures the number of pooled QUIC connections maintained by Client.
func WithPoolSize(n int) DialOption {
	return func(c *dialConfig) {
		if n > 0 {
			c.poolSize = n
		}
	}
}

// WithAutoReconnect toggles transparent reconnection when a pooled QUIC session drops.
func WithAutoReconnect(enabled bool) DialOption {
	return func(c *dialConfig) {
		c.autoReconnect = enabled
	}
}

// With0RTT enables QUIC 0-RTT early-data dialing when TLS 1.3 session tickets are cached.
func With0RTT(enabled bool) DialOption {
	return func(c *dialConfig) {
		c.use0RTT = enabled
	}
}

type pooledConn struct {
	mu        sync.Mutex
	conn      *quic.Conn
	ctrl      *quic.Stream
	sessionID uint64
	reqSeq    atomic.Uint64
}

func (p *pooledConn) alive() bool {
	return p.conn != nil && p.ctrl != nil && p.conn.Context().Err() == nil
}

func (p *pooledConn) close() {
	if p.ctrl != nil {
		_ = p.ctrl.Close()
		p.ctrl = nil
	}
	if p.conn != nil {
		_ = p.conn.CloseWithError(0, "client closing")
		p.conn = nil
	}
}

// Client is a concurrency-safe pooled QUIC client for CladeDB.
type Client struct {
	addr string
	cfg  dialConfig

	mu     sync.RWMutex
	closed bool
	slots  []*pooledConn
	rr     atomic.Uint64
}

// Dial connects to a CladeDB QUIC NET VP endpoint at addr (ALPN "cladedb-dli/1"),
// opens Stream 0 for control handshakes, and returns a pooled Client.
func Dial(ctx context.Context, addr string, opts ...DialOption) (*Client, error) {
	cfg := dialConfig{
		clientName:    "cladedb-go",
		clientVersion: "1.0.0",
		poolSize:      1,
		autoReconnect: true,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.tlsConfig == nil {
		cfg.tlsConfig = &tls.Config{
			MinVersion:         tls.VersionTLS13,
			NextProtos:         []string{wire.ALPN},
			ClientSessionCache: tls.NewLRUClientSessionCache(64),
		}
	} else {
		cfg.tlsConfig.MinVersion = tls.VersionTLS13
		hasALPN := false
		for _, p := range cfg.tlsConfig.NextProtos {
			if p == wire.ALPN {
				hasALPN = true
				break
			}
		}
		if !hasALPN {
			cfg.tlsConfig.NextProtos = append([]string{wire.ALPN}, cfg.tlsConfig.NextProtos...)
		}
		if cfg.tlsConfig.ClientSessionCache == nil {
			cfg.tlsConfig.ClientSessionCache = tls.NewLRUClientSessionCache(64)
		}
	}
	if cfg.quicConfig == nil {
		cfg.quicConfig = &quic.Config{
			MaxIncomingStreams:             4096,
			HandshakeIdleTimeout:           10 * time.Second,
			MaxIdleTimeout:                 60 * time.Second,
			KeepAlivePeriod:                15 * time.Second,
			InitialStreamReceiveWindow:     512 << 10,
			MaxStreamReceiveWindow:         6 << 20,
			InitialConnectionReceiveWindow: 1 << 20,
			MaxConnectionReceiveWindow:     16 << 20,
		}
	}

	c := &Client{
		addr:  addr,
		cfg:   cfg,
		slots: make([]*pooledConn, cfg.poolSize),
	}
	for i := 0; i < cfg.poolSize; i++ {
		pc := &pooledConn{}
		if err := c.connectSlot(ctx, pc); err != nil {
			_ = c.Close()
			return nil, err
		}
		c.slots[i] = pc
	}
	return c, nil
}

func (c *Client) connectSlot(ctx context.Context, pc *pooledConn) error {
	pc.close()

	var (
		conn *quic.Conn
		err  error
	)
	if c.cfg.use0RTT {
		conn, err = quic.DialAddrEarly(ctx, c.addr, c.cfg.tlsConfig.Clone(), c.cfg.quicConfig.Clone())
	} else {
		conn, err = quic.DialAddr(ctx, c.addr, c.cfg.tlsConfig.Clone(), c.cfg.quicConfig.Clone())
	}
	if err != nil {
		return fmt.Errorf("cladedb: dial %s: %w", c.addr, err)
	}

	ctrl, err := conn.OpenStreamSync(ctx)
	if err != nil {
		_ = conn.CloseWithError(0, "open control stream failed")
		return fmt.Errorf("cladedb: open control stream: %w", err)
	}

	// Send OpHello on Stream 0.
	helloP, err := wire.EncodeHelloRequest(&wire.HelloRequest{
		ClientName:    c.cfg.clientName,
		ClientVersion: c.cfg.clientVersion,
		Features:      1,
	})
	if err != nil {
		_ = conn.CloseWithError(0, "encode hello")
		return err
	}
	reqID := pc.reqSeq.Add(1)
	if _, err := wire.WriteFrame(ctrl, wire.NewHeader(wire.OpHello, 0, reqID, 0), helloP); err != nil {
		_ = conn.CloseWithError(0, "write hello")
		return fmt.Errorf("cladedb: hello write: %w", err)
	}
	h, rp, err := readFrameWithContext(ctx, ctrl)
	if err != nil {
		_ = conn.CloseWithError(0, "read hello")
		return fmt.Errorf("cladedb: hello read: %w", err)
	}
	if err := checkFrameError(h, rp); err != nil {
		_ = conn.CloseWithError(0, "hello error")
		return err
	}
	hResp, err := wire.DecodeHelloResponse(rp)
	if err != nil {
		_ = conn.CloseWithError(0, "decode hello")
		return err
	}

	// Optional explicit OpAuth on Stream 0.
	if c.cfg.auth != nil {
		authP, err := wire.EncodeAuthRequest(c.cfg.auth)
		if err != nil {
			_ = conn.CloseWithError(0, "encode auth")
			return err
		}
		authReqID := pc.reqSeq.Add(1)
		if _, err := wire.WriteFrame(ctrl, wire.NewHeader(wire.OpAuth, 0, authReqID, 0), authP); err != nil {
			_ = conn.CloseWithError(0, "write auth")
			return fmt.Errorf("cladedb: auth write: %w", err)
		}
		ah, arp, err := readFrameWithContext(ctx, ctrl)
		if err != nil {
			_ = conn.CloseWithError(0, "read auth")
			return fmt.Errorf("cladedb: auth read: %w", err)
		}
		if err := checkFrameError(ah, arp); err != nil {
			_ = conn.CloseWithError(0, "auth error")
			return err
		}
		aResp, err := wire.DecodeAuthResponse(arp)
		if err != nil {
			_ = conn.CloseWithError(0, "decode auth")
			return err
		}
		if !aResp.Authenticated {
			_ = conn.CloseWithError(0, "auth rejected")
			return dli.NewError(dli.StatusAM, fmt.Sprintf("authentication failed: %s", aResp.Message))
		}
	}

	pc.conn = conn
	pc.ctrl = ctrl
	pc.sessionID = hResp.SessionID
	return nil
}

func (c *Client) pickSlot(ctx context.Context) (*pooledConn, error) {
	c.mu.RLock()
	if c.closed {
		c.mu.RUnlock()
		return nil, ErrClientClosed
	}
	idx := int(c.rr.Add(1)-1) % len(c.slots)
	pc := c.slots[idx]
	c.mu.RUnlock()

	pc.mu.Lock()
	if !pc.alive() {
		if !c.cfg.autoReconnect {
			pc.mu.Unlock()
			return nil, ErrClientClosed
		}
		if err := c.connectSlot(ctx, pc); err != nil {
			pc.mu.Unlock()
			return nil, err
		}
	}
	pc.mu.Unlock()
	return pc, nil
}

func (c *Client) controlRPC(ctx context.Context, op wire.Op, payload []byte) (wire.Header, []byte, error) {
	c.mu.RLock()
	if c.closed {
		c.mu.RUnlock()
		return wire.Header{}, nil, ErrClientClosed
	}
	pc := c.slots[0]
	c.mu.RUnlock()

	pc.mu.Lock()
	defer pc.mu.Unlock()

	attempt := func() (wire.Header, []byte, error) {
		if !pc.alive() {
			if !c.cfg.autoReconnect {
				return wire.Header{}, nil, ErrClientClosed
			}
			if err := c.connectSlot(ctx, pc); err != nil {
				return wire.Header{}, nil, err
			}
		}
		reqID := pc.reqSeq.Add(1)
		if _, err := wire.WriteFrame(pc.ctrl, wire.NewHeader(op, 0, reqID, 0), payload); err != nil {
			return wire.Header{}, nil, err
		}
		return readFrameWithContext(ctx, pc.ctrl)
	}

	h, rp, err := attempt()
	if err != nil && c.cfg.autoReconnect && ctx.Err() == nil {
		pc.close()
		h, rp, err = attempt()
	}
	if err != nil {
		return wire.Header{}, nil, err
	}
	if err := checkFrameError(h, rp); err != nil {
		return h, nil, err
	}
	return h, rp, nil
}

// OpenPCB opens a dedicated bidirectional QUIC stream bound to a stateful PCB
// cursor and Unit of Work scoped to viewName.
func (c *Client) OpenPCB(ctx context.Context, viewName string) (*PCB, error) {
	pc, err := c.pickSlot(ctx)
	if err != nil {
		return nil, err
	}

	openOnce := func() (*PCB, error) {
		pc.mu.Lock()
		conn := pc.conn
		pc.mu.Unlock()
		if conn == nil {
			return nil, ErrClientClosed
		}
		st, err := conn.OpenStreamSync(ctx)
		if err != nil {
			return nil, err
		}
		reqPayload, err := wire.EncodeOpenPCBRequest(&wire.OpenPCBRequest{ViewName: viewName})
		if err != nil {
			_ = st.Close()
			return nil, err
		}
		if _, err := wire.WriteFrame(st, wire.NewHeader(wire.OpOpenPCB, 0, 1, 0), reqPayload); err != nil {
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
		resp, decErr := wire.DecodeOpenPCBResponse(rp)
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
		pcb := &PCB{
			client:   c,
			stream:   st,
			pcbID:    resp.PCBID,
			viewName: resp.ViewName,
		}
		pcb.reqSeq.Store(1)
		return pcb, nil
	}

	pcb, err := openOnce()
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
	return pcb, err
}

// ApplyDDL sends a transactional DDL script over Stream 0.
func (c *Client) ApplyDDL(ctx context.Context, ddl string) (string, error) {
	reqP, err := wire.EncodeDDLRequest(&wire.DDLRequest{DDL: ddl})
	if err != nil {
		return "", err
	}
	_, rp, err := c.controlRPC(ctx, wire.OpDDL, reqP)
	if err != nil {
		return "", err
	}
	resp, err := wire.DecodeDDLResponse(rp)
	if err != nil {
		return "", err
	}
	if resp.Error != "" || !resp.Status.OK() {
		status := resp.Status
		if status == dli.StatusOK {
			status = dli.StatusAD
		}
		return "", dli.NewError(status, resp.Error)
	}
	return resp.Summary, nil
}

// Stat queries live server telemetry matching storage-engine/cladestat flags over Stream 0.
func (c *Client) Stat(ctx context.Context, flags string) ([]byte, error) {
	reqP, err := wire.EncodeStatRequest(&wire.StatRequest{Flags: flags})
	if err != nil {
		return nil, err
	}
	_, rp, err := c.controlRPC(ctx, wire.OpStat, reqP)
	if err != nil {
		return nil, err
	}
	resp, err := wire.DecodeStatResponse(rp)
	if err != nil {
		return nil, err
	}
	if resp.Error != "" || !resp.Status.OK() {
		status := resp.Status
		if status == dli.StatusOK {
			status = dli.StatusAD
		}
		return nil, dli.NewError(status, resp.Error)
	}
	return resp.Payload, nil
}

// ExtAdmin invokes a Extension administrative action over Stream 0.
func (c *Client) ExtAdmin(ctx context.Context, action string, args map[string]string) ([]byte, error) {
	reqP, err := wire.EncodeExtAdminRequest(&wire.ExtAdminRequest{Action: action, Args: args})
	if err != nil {
		return nil, err
	}
	_, rp, err := c.controlRPC(ctx, wire.OpExtAdmin, reqP)
	if err != nil {
		return nil, err
	}
	resp, err := wire.DecodeExtAdminResponse(rp)
	if err != nil {
		return nil, err
	}
	if resp.Error != "" || !resp.Status.OK() {
		status := resp.Status
		if status == dli.StatusOK {
			status = dli.StatusAD
		}
		return nil, dli.NewError(status, resp.Error)
	}
	return resp.Payload, nil
}

// ReorgAdmin invokes an Online Reorganization (OLR) control-plane request over
// QUIC Stream 0 (wire.OpReorgAdmin).
func (c *Client) ReorgAdmin(ctx context.Context, req *wire.ReorgAdminRequest) (*wire.ReorgAdminResponse, error) {
	if req == nil {
		return nil, dli.NewError(dli.StatusAD, "nil ReorgAdminRequest")
	}
	reqP, err := wire.EncodeReorgAdminRequest(req)
	if err != nil {
		return nil, err
	}
	_, rp, err := c.controlRPC(ctx, wire.OpReorgAdmin, reqP)
	if err != nil {
		return nil, err
	}
	return wire.DecodeReorgAdminResponse(rp)
}

func (c *Client) reorgAction(ctx context.Context, req *wire.ReorgAdminRequest) ([]byte, error) {
	resp, err := c.ReorgAdmin(ctx, req)
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		msg := resp.Message
		if msg == "" {
			msg = fmt.Sprintf("reorg %s failed", req.Action)
		}
		return resp.Data, dli.NewError(dli.StatusAD, msg)
	}
	return resp.Data, nil
}

// StartOnlineReorg starts a hierarchical dual-side Online Reorganization (OLR) on
// treeName over QUIC Stream 0 and returns the JSON status payload.
func (c *Client) StartOnlineReorg(ctx context.Context, treeName string, newAnchors, uorSize, paceMS uint32, randomizer string) ([]byte, error) {
	return c.reorgAction(ctx, &wire.ReorgAdminRequest{
		Action:        "start",
		TreeName:      treeName,
		NewAnchors:    newAnchors,
		NewRandomizer: randomizer,
		UORSize:       uorSize,
		PaceMS:        paceMS,
	})
}

// ReorgStatus queries the live Online Reorganization status JSON for treeName.
func (c *Client) ReorgStatus(ctx context.Context, treeName string) ([]byte, error) {
	return c.reorgAction(ctx, &wire.ReorgAdminRequest{
		Action:   "status",
		TreeName: treeName,
	})
}

// PauseOnlineReorg pauses an active Online Reorganization at the next UOR
// boundary and returns the updated JSON status payload.
func (c *Client) PauseOnlineReorg(ctx context.Context, treeName string) ([]byte, error) {
	return c.reorgAction(ctx, &wire.ReorgAdminRequest{
		Action:   "pause",
		TreeName: treeName,
	})
}

// ResumeOnlineReorg resumes a paused Online Reorganization from its durable UOR
// cursor and returns the updated JSON status payload.
func (c *Client) ResumeOnlineReorg(ctx context.Context, treeName string) ([]byte, error) {
	return c.reorgAction(ctx, &wire.ReorgAdminRequest{
		Action:   "resume",
		TreeName: treeName,
	})
}

// AbortOnlineReorg aborts an in-progress Online Reorganization cleanly and
// returns the resulting JSON status payload.
func (c *Client) AbortOnlineReorg(ctx context.Context, treeName string) ([]byte, error) {
	return c.reorgAction(ctx, &wire.ReorgAdminRequest{
		Action:   "abort",
		TreeName: treeName,
	})
}

// ListReorgs lists all active and historical Online Reorganizations as JSON.
func (c *Client) ListReorgs(ctx context.Context) ([]byte, error) {
	return c.reorgAction(ctx, &wire.ReorgAdminRequest{
		Action: "list",
	})
}

// SessionID returns the primary pooled QUIC connection's server-assigned session ID.
func (c *Client) SessionID() uint64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if len(c.slots) == 0 || c.slots[0] == nil {
		return 0
	}
	c.slots[0].mu.Lock()
	defer c.slots[0].mu.Unlock()
	return c.slots[0].sessionID
}

// Addr returns the target server address.
func (c *Client) Addr() string {
	return c.addr
}

// PoolSize returns the configured QUIC connection pool size.
func (c *Client) PoolSize() int {
	return len(c.slots)
}

// Close closes all pooled QUIC connections.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	slots := c.slots
	c.mu.Unlock()

	for _, pc := range slots {
		if pc == nil {
			continue
		}
		pc.mu.Lock()
		pc.close()
		pc.mu.Unlock()
	}
	return nil
}

func readFrameWithContext(ctx context.Context, st *quic.Stream) (wire.Header, []byte, error) {
	if dl, ok := ctx.Deadline(); ok {
		_ = st.SetReadDeadline(dl)
		defer func() { _ = st.SetReadDeadline(time.Time{}) }()
	}
	if ctx.Done() != nil {
		stop := context.AfterFunc(ctx, func() {
			_ = st.SetReadDeadline(time.Now())
		})
		defer stop()
	}
	h, p, err := wire.ReadFrame(st)
	if err != nil && ctx.Err() != nil {
		return wire.Header{}, nil, ctx.Err()
	}
	return h, p, err
}

func checkFrameError(h wire.Header, payload []byte) error {
	if h.Op == wire.OpHARedirect {
		redir, err := wire.DecodeHARedirect(payload)
		if err != nil {
			return err
		}
		return &RedirectError{LeaderAddr: redir.LeaderAddr, Epoch: redir.Epoch, Reason: redir.Reason}
	}
	if !h.HasFlag(wire.FlagError) {
		return nil
	}
	ep, err := wire.DecodeErrorPayload(payload)
	if err != nil {
		return fmt.Errorf("cladedb: remote frame error (op=%s)", h.Op)
	}
	status := ep.Status
	if status == dli.StatusOK {
		status = dli.StatusAD
	}
	return dli.NewError(status, ep.Message)
}
