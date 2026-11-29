// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package wire

import (
	"encoding/json"
	"fmt"

	"github.com/stratum42/cladedb/pkg/dli"
)

// AAACoARequest carries a live RFC 5176 Change-of-Authorization update pushed
// on Stream 0 (narrowing VIEW/PROCOPT, role update, or live Scale license apply).
type AAACoARequest struct {
	SessionID      string            `json:"session_id,omitempty"`
	AllowedViews   []string          `json:"allowed_views,omitempty"`
	MaxProcOpt     string            `json:"max_proc_opt,omitempty"`
	SessionTimeout uint32            `json:"session_timeout_sec,omitempty"`
	LicenseToken   []byte            `json:"license_token,omitempty"`
	Attributes     map[string]string `json:"attributes,omitempty"`
	Reason         string            `json:"reason,omitempty"`
}

// AAACoAResponse acknowledges a live CoA mutation.
type AAACoAResponse struct {
	Accepted bool   `json:"accepted"`
	Message  string `json:"message,omitempty"`
}

// AAADisconnectRequest carries an RFC 5176 Packet-of-Disconnect (PoD) revocation
// or split-brain fencing command.
type AAADisconnectRequest struct {
	SessionID string `json:"session_id,omitempty"`
	Reason    string `json:"reason"`
	Epoch     uint64 `json:"epoch,omitempty"`
}

// SessionResumeRequest resumes an authenticated PSB session on a newly promoted
// standby using a cluster-synchronized Mirrored Session Ticket (0-RTT failover).
type SessionResumeRequest struct {
	Ticket             []byte   `json:"ticket"`
	LastIdempotencySeq uint64   `json:"last_idempotency_seq,omitempty"`
	ReopenViews        []string `json:"reopen_views,omitempty"`
}

// SessionResumeResponse confirms mirrored session resumption on the new primary.
type SessionResumeResponse struct {
	Resumed      bool     `json:"resumed"`
	SessionID    uint64   `json:"session_id"`
	Principal    string   `json:"principal,omitempty"`
	Epoch        uint64   `json:"epoch"`
	ActiveViews  []string `json:"active_views,omitempty"`
	FreshTicket  []byte   `json:"fresh_ticket,omitempty"`
	ErrorMessage string   `json:"error,omitempty"`
}

// WatchdogProbe is a lightweight keepalive / orphan-lock probe on Stream 0.
type WatchdogProbe struct {
	SessionID uint64 `json:"session_id"`
	Seq       uint64 `json:"seq"`
	HoldCount uint32 `json:"hold_count,omitempty"`
	Ack       bool   `json:"ack,omitempty"`
}

// DLIBurstRequest pipelines multiple DL/I calls in one QUIC frame (packet-burst).
type DLIBurstRequest struct {
	StopOnError bool               `json:"stop_on_error,omitempty"`
	Calls       []*dli.CallRequest `json:"calls"`
}

// DLIBurstResponse returns per-call responses plus a compact success bitmap.
type DLIBurstResponse struct {
	StatusBitmap []byte              `json:"status_bitmap"` // bit i == 1 means Calls[i] succeeded (StatusOK)
	Responses    []*dli.CallResponse `json:"responses"`
}

// KVOpRequest executes a hierarchical MEMSPACE operation over Stream 0.
type KVOpRequest struct {
	Space       string `json:"space,omitempty"` // default "mem_default"
	Op          string `json:"op"`              // "SET"|"GET"|"DEL"|"INCR"|"INCR_DEC128"|"INCR_DEC128_CAP"|"EXPIRE"|"TTL"|"LIST"|"LEASE_ACQUIRE"|"LEASE_RENEW"|"LEASE_RELEASE"|"STATS"
	Path        string `json:"path,omitempty"`
	Value       []byte `json:"value,omitempty"`
	IntDelta    int64  `json:"int_delta,omitempty"`
	DecDelta    string `json:"dec_delta,omitempty"`
	DecCap      string `json:"dec_cap,omitempty"`
	TTLMS       int64  `json:"ttl_ms,omitempty"`
	NX          bool   `json:"nx,omitempty"`
	XX          bool   `json:"xx,omitempty"`
	Owner       string `json:"owner,omitempty"`
	FenceToken  uint64 `json:"fence_token,omitempty"`
}

// KVEntryWire is the wire projection of one hierarchical MEMSPACE node.
type KVEntryWire struct {
	Path        string `json:"path"`
	Kind        string `json:"kind"`
	Value       []byte `json:"value,omitempty"`
	Int64Val    int64  `json:"int64_val,omitempty"`
	Dec128Val   string `json:"dec128_val,omitempty"`
	Version     uint64 `json:"version"`
	TTLMS       int64  `json:"ttl_ms,omitempty"`
	ChildCount  int    `json:"child_count,omitempty"`
	LeaseOwner  string `json:"lease_owner,omitempty"`
	FenceToken  uint64 `json:"fence_token,omitempty"`
}

// KVOpResponse is the wire result of a hierarchical MEMSPACE operation.
type KVOpResponse struct {
	OK          bool          `json:"ok"`
	Found       bool          `json:"found,omitempty"`
	Allowed     bool          `json:"allowed,omitempty"`
	Deleted     int           `json:"deleted,omitempty"`
	Int64Val    int64         `json:"int64_val,omitempty"`
	Dec128Val   string        `json:"dec128_val,omitempty"`
	TTLMS       int64         `json:"ttl_ms,omitempty"`
	FenceToken  uint64        `json:"fence_token,omitempty"`
	Entry       *KVEntryWire  `json:"entry,omitempty"`
	Children    []KVEntryWire `json:"children,omitempty"`
	StatsJSON   []byte        `json:"stats_json,omitempty"`
	Error       string        `json:"error,omitempty"`
}

// KVWatchRequest subscribes to live subtree mutations under Prefix.
type KVWatchRequest struct {
	Space  string `json:"space,omitempty"`
	Prefix string `json:"prefix"`
}

// KVWatchEvent streams one subtree mutation back to the watcher.
type KVWatchEvent struct {
	Kind      string `json:"kind"` // "SET"|"DELETE"|"EXPIRE"|"INCR"|"LEASE"
	Path      string `json:"path"`
	Version   uint64 `json:"version"`
	Value     []byte `json:"value,omitempty"`
	Int64Val  int64  `json:"int64_val,omitempty"`
	Dec128Val string `json:"dec128_val,omitempty"`
	UnixNS    int64  `json:"unix_ns"`
}

func encodeJSONPayload(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("wire: encode payload: %w", err)
	}
	if uint32(len(b)) > MaxFramePayload {
		return nil, ErrFrameTooLarge
	}
	return b, nil
}

func decodeJSONPayload(data []byte, dst any) error {
	if len(data) == 0 {
		return ErrTruncated
	}
	if err := json.Unmarshal(data, dst); err != nil {
		return fmt.Errorf("wire: decode payload: %w", err)
	}
	return nil
}

func EncodeAAACoARequest(r *AAACoARequest) ([]byte, error) { return encodeJSONPayload(r) }
func DecodeAAACoARequest(b []byte) (*AAACoARequest, error) {
	var r AAACoARequest
	return &r, decodeJSONPayload(b, &r)
}
func EncodeAAACoAResponse(r *AAACoAResponse) ([]byte, error) { return encodeJSONPayload(r) }
func DecodeAAACoAResponse(b []byte) (*AAACoAResponse, error) {
	var r AAACoAResponse
	return &r, decodeJSONPayload(b, &r)
}
func EncodeAAADisconnectRequest(r *AAADisconnectRequest) ([]byte, error) { return encodeJSONPayload(r) }
func DecodeAAADisconnectRequest(b []byte) (*AAADisconnectRequest, error) {
	var r AAADisconnectRequest
	return &r, decodeJSONPayload(b, &r)
}
func EncodeSessionResumeRequest(r *SessionResumeRequest) ([]byte, error) { return encodeJSONPayload(r) }
func DecodeSessionResumeRequest(b []byte) (*SessionResumeRequest, error) {
	var r SessionResumeRequest
	return &r, decodeJSONPayload(b, &r)
}
func EncodeSessionResumeResponse(r *SessionResumeResponse) ([]byte, error) {
	return encodeJSONPayload(r)
}
func DecodeSessionResumeResponse(b []byte) (*SessionResumeResponse, error) {
	var r SessionResumeResponse
	return &r, decodeJSONPayload(b, &r)
}
func EncodeWatchdogProbe(r *WatchdogProbe) ([]byte, error) { return encodeJSONPayload(r) }
func DecodeWatchdogProbe(b []byte) (*WatchdogProbe, error) {
	var r WatchdogProbe
	return &r, decodeJSONPayload(b, &r)
}
func EncodeDLIBurstRequest(r *DLIBurstRequest) ([]byte, error) {
	// Binary framing reusing canonical EncodeCallRequest for every call so Dec128/BitString/UUID stay bit-exact.
	var out []byte
	stopByte := byte(0)
	if r.StopOnError {
		stopByte = 1
	}
	out = append(out, stopByte)
	var cnt [4]byte
	cnt[0] = byte(len(r.Calls))
	cnt[1] = byte(len(r.Calls) >> 8)
	cnt[2] = byte(len(r.Calls) >> 16)
	cnt[3] = byte(len(r.Calls) >> 24)
	out = append(out, cnt[:]...)
	for _, c := range r.Calls {
		cb, err := EncodeCallRequest(c)
		if err != nil {
			return nil, err
		}
		var cl [4]byte
		cl[0] = byte(len(cb))
		cl[1] = byte(len(cb) >> 8)
		cl[2] = byte(len(cb) >> 16)
		cl[3] = byte(len(cb) >> 24)
		out = append(out, cl[:]...)
		out = append(out, cb...)
	}
	if uint32(len(out)) > MaxFramePayload {
		return nil, ErrFrameTooLarge
	}
	return out, nil
}
func DecodeDLIBurstRequest(b []byte) (*DLIBurstRequest, error) {
	if len(b) < 5 {
		return nil, ErrTruncated
	}
	r := &DLIBurstRequest{StopOnError: b[0] != 0}
	n := int(uint32(b[1]) | uint32(b[2])<<8 | uint32(b[3])<<16 | uint32(b[4])<<24)
	off := 5
	r.Calls = make([]*dli.CallRequest, 0, n)
	for i := 0; i < n; i++ {
		if off+4 > len(b) {
			return nil, ErrTruncated
		}
		cl := int(uint32(b[off]) | uint32(b[off+1])<<8 | uint32(b[off+2])<<16 | uint32(b[off+3])<<24)
		off += 4
		if off+cl > len(b) {
			return nil, ErrTruncated
		}
		call, err := DecodeCallRequest(b[off : off+cl])
		if err != nil {
			return nil, err
		}
		r.Calls = append(r.Calls, call)
		off += cl
	}
	if off != len(b) {
		return nil, ErrTrailingBytes
	}
	return r, nil
}
func EncodeDLIBurstResponse(r *DLIBurstResponse) ([]byte, error) {
	var out []byte
	var bl [4]byte
	bl[0] = byte(len(r.StatusBitmap))
	bl[1] = byte(len(r.StatusBitmap) >> 8)
	bl[2] = byte(len(r.StatusBitmap) >> 16)
	bl[3] = byte(len(r.StatusBitmap) >> 24)
	out = append(out, bl[:]...)
	out = append(out, r.StatusBitmap...)
	var cnt [4]byte
	cnt[0] = byte(len(r.Responses))
	cnt[1] = byte(len(r.Responses) >> 8)
	cnt[2] = byte(len(r.Responses) >> 16)
	cnt[3] = byte(len(r.Responses) >> 24)
	out = append(out, cnt[:]...)
	for _, resp := range r.Responses {
		rb, err := EncodeCallResponse(resp)
		if err != nil {
			return nil, err
		}
		var rl [4]byte
		rl[0] = byte(len(rb))
		rl[1] = byte(len(rb) >> 8)
		rl[2] = byte(len(rb) >> 16)
		rl[3] = byte(len(rb) >> 24)
		out = append(out, rl[:]...)
		out = append(out, rb...)
	}
	if uint32(len(out)) > MaxFramePayload {
		return nil, ErrFrameTooLarge
	}
	return out, nil
}
func DecodeDLIBurstResponse(b []byte) (*DLIBurstResponse, error) {
	if len(b) < 8 {
		return nil, ErrTruncated
	}
	bl := int(uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24)
	off := 4
	if off+bl+4 > len(b) {
		return nil, ErrTruncated
	}
	r := &DLIBurstResponse{
		StatusBitmap: append([]byte(nil), b[off:off+bl]...),
	}
	off += bl
	n := int(uint32(b[off]) | uint32(b[off+1])<<8 | uint32(b[off+2])<<16 | uint32(b[off+3])<<24)
	off += 4
	r.Responses = make([]*dli.CallResponse, 0, n)
	for i := 0; i < n; i++ {
		if off+4 > len(b) {
			return nil, ErrTruncated
		}
		rl := int(uint32(b[off]) | uint32(b[off+1])<<8 | uint32(b[off+2])<<16 | uint32(b[off+3])<<24)
		off += 4
		if off+rl > len(b) {
			return nil, ErrTruncated
		}
		resp, err := DecodeCallResponse(b[off : off+rl])
		if err != nil {
			return nil, err
		}
		r.Responses = append(r.Responses, resp)
		off += rl
	}
	if off != len(b) {
		return nil, ErrTrailingBytes
	}
	return r, nil
}
func EncodeKVOpRequest(r *KVOpRequest) ([]byte, error) { return encodeJSONPayload(r) }
func DecodeKVOpRequest(b []byte) (*KVOpRequest, error) {
	var r KVOpRequest
	return &r, decodeJSONPayload(b, &r)
}
func EncodeKVOpResponse(r *KVOpResponse) ([]byte, error) { return encodeJSONPayload(r) }
func DecodeKVOpResponse(b []byte) (*KVOpResponse, error) {
	var r KVOpResponse
	return &r, decodeJSONPayload(b, &r)
}
func EncodeKVWatchRequest(r *KVWatchRequest) ([]byte, error) { return encodeJSONPayload(r) }
func DecodeKVWatchRequest(b []byte) (*KVWatchRequest, error) {
	var r KVWatchRequest
	return &r, decodeJSONPayload(b, &r)
}
func EncodeKVWatchEvent(r *KVWatchEvent) ([]byte, error) { return encodeJSONPayload(r) }
func DecodeKVWatchEvent(b []byte) (*KVWatchEvent, error) {
	var r KVWatchEvent
	return &r, decodeJSONPayload(b, &r)
}
