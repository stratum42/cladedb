// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package wire defines CladeDB's canonical little-endian binary wire protocol
// for DL/I, Smart Large Objects, Analytics VP, DDL, and control traffic over
// QUIC (ALPN "cladedb-dli/1").
package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	// ALPN is the TLS 1.3 ALPN protocol identifier negotiated on QUIC connections.
	ALPN = "cladedb-dli/1"

	// HeaderSize is the exact fixed byte size of a wire frame header.
	HeaderSize = 20

	// ProtocolVersion is the current canonical wire protocol version.
	ProtocolVersion uint16 = 1

	// MaxFramePayload is the hard ceiling (16 MiB) on a single frame payload.
	MaxFramePayload uint32 = 16 << 20

	// Magic0 and Magic1 form the 2-byte ASCII frame magic "CL".
	Magic0 byte = 'C'
	Magic1 byte = 'L'
)

// MagicBytes is the canonical 2-byte frame magic prefix.
var MagicBytes = [2]byte{Magic0, Magic1}

// Op identifies the wire frame operation code.
type Op uint8

const (
	OpHello         Op = 1
	OpAuth          Op = 2
	OpDDL           Op = 3
	OpStat          Op = 4
	OpExtAdmin      Op = 5
	OpOpenPCB       Op = 6
	OpDLICall       Op = 7
	OpDLISweepChunk Op = 8
	OpLOOpen        Op = 9
	OpLORead        Op = 10
	OpLOWrite       Op = 11
	OpLOStat        Op = 12
	OpAnalyze       Op = 13
	OpClosePCB      Op = 14
	OpHARedirect    Op = 15
	OpReorgAdmin    Op = 0x10
	OpAAACoA        Op = 0x11
	OpAAADisconnect Op = 0x12
	OpSessionResume Op = 0x13
	OpWatchdog      Op = 0x14
	OpDLIBurst      Op = 0x15
	OpKVOp          Op = 0x16
	OpKVWatch       Op = 0x17
	OpOpenExtStream Op = 0x18
	OpExtFrame      Op = 0x19
)

// Valid reports whether o is a recognized wire protocol operation code.
func (o Op) Valid() bool {
	return o >= OpHello && o <= OpExtFrame
}

// IsControl reports whether o belongs on Stream 0 (the session control stream).
func (o Op) IsControl() bool {
	switch o {
	case OpHello, OpAuth, OpDDL, OpStat, OpExtAdmin, OpHARedirect, OpReorgAdmin,
		OpAAACoA, OpAAADisconnect, OpSessionResume, OpWatchdog, OpKVOp, OpKVWatch:
		return true
	default:
		return false
	}
}

// String returns the symbolic name of o.
func (o Op) String() string {
	switch o {
	case OpHello:
		return "HELLO"
	case OpAuth:
		return "AUTH"
	case OpDDL:
		return "DDL"
	case OpStat:
		return "STAT"
	case OpExtAdmin:
		return "EXT_ADMIN"
	case OpOpenPCB:
		return "OPEN_PCB"
	case OpDLICall:
		return "DLI_CALL"
	case OpDLISweepChunk:
		return "DLI_SWEEP_CHUNK"
	case OpLOOpen:
		return "LO_OPEN"
	case OpLORead:
		return "LO_READ"
	case OpLOWrite:
		return "LO_WRITE"
	case OpLOStat:
		return "LO_STAT"
	case OpAnalyze:
		return "ANALYZE"
	case OpClosePCB:
		return "CLOSE_PCB"
	case OpHARedirect:
		return "HA_REDIRECT"
	case OpReorgAdmin:
		return "REORG_ADMIN"
	case OpAAACoA:
		return "AAA_COA"
	case OpAAADisconnect:
		return "AAA_DISCONNECT"
	case OpSessionResume:
		return "SESSION_RESUME"
	case OpWatchdog:
		return "WATCHDOG"
	case OpDLIBurst:
		return "DLI_BURST"
	case OpKVOp:
		return "KV_OP"
	case OpKVWatch:
		return "KV_WATCH"
	case OpOpenExtStream:
		return "OPEN_EXT_STREAM"
	case OpExtFrame:
		return "EXT_FRAME"
	default:
		return fmt.Sprintf("OP(%d)", uint8(o))
	}
}

// Frame header Flags bitmask.
const (
	FlagNone         uint8 = 0
	FlagTrace        uint8 = 1 << 0
	FlagPathCall     uint8 = 1 << 1
	FlagStreamSweep  uint8 = 1 << 2
	FlagParityVerify uint8 = 1 << 3
	FlagEndOfStream  uint8 = 1 << 4
	FlagError        uint8 = 1 << 5
)

// Wire framing errors.
var (
	ErrHeaderTooShort  = errors.New("wire: frame header shorter than 20 bytes")
	ErrBadMagic        = errors.New("wire: invalid frame magic")
	ErrBadVersion      = errors.New("wire: unsupported protocol version")
	ErrInvalidOp       = errors.New("wire: unrecognized op code")
	ErrFrameTooLarge   = errors.New("wire: frame payload exceeds 16 MiB ceiling")
	ErrTruncated       = errors.New("wire: truncated binary payload")
	ErrTrailingBytes   = errors.New("wire: unexpected trailing bytes in payload")
	ErrInvalidUTF8     = errors.New("wire: invalid UTF-8 string")
	ErrDepthExceeded   = errors.New("wire: expression nesting depth exceeded")
	ErrInvalidValueTag = errors.New("wire: unsupported value type tag")
)

// Header is the canonical 20-byte little-endian frame header:
//
//	[0:2]   Magic      ("CL")
//	[2:4]   Version    (1)
//	[4]     Op         (uint8)
//	[5]     Flags      (uint8)
//	[6:8]   HeaderPad  (uint16)
//	[8:16]  ReqID      (uint64)
//	[16:20] PayloadLen (uint32)
type Header struct {
	Magic      [2]byte
	Version    uint16
	Op         Op
	Flags      uint8
	HeaderPad  uint16
	ReqID      uint64
	PayloadLen uint32
}

// NewHeader constructs a canonical frame header initialized with Magic "CL"
// and ProtocolVersion 1.
func NewHeader(op Op, flags uint8, reqID uint64, payloadLen uint32) Header {
	return Header{
		Magic:      MagicBytes,
		Version:    ProtocolVersion,
		Op:         op,
		Flags:      flags,
		ReqID:      reqID,
		PayloadLen: payloadLen,
	}
}

// HasFlag reports whether all bits in flag are set on h.
func (h Header) HasFlag(flag uint8) bool {
	return h.Flags&flag == flag
}

// EncodeHeader writes h in canonical little-endian byte order into dst with
// zero heap allocations. Zero Magic or Version fields default to "CL" and 1.
func EncodeHeader(dst *[HeaderSize]byte, h Header) {
	if h.Magic == ([2]byte{}) {
		dst[0] = Magic0
		dst[1] = Magic1
	} else {
		dst[0] = h.Magic[0]
		dst[1] = h.Magic[1]
	}
	ver := h.Version
	if ver == 0 {
		ver = ProtocolVersion
	}
	binary.LittleEndian.PutUint16(dst[2:4], ver)
	dst[4] = byte(h.Op)
	dst[5] = h.Flags
	binary.LittleEndian.PutUint16(dst[6:8], h.HeaderPad)
	binary.LittleEndian.PutUint64(dst[8:16], h.ReqID)
	binary.LittleEndian.PutUint32(dst[16:20], h.PayloadLen)
}

// PutHeader validates and encodes h into dst[0:20] with zero heap allocations.
func PutHeader(dst []byte, h Header) error {
	if len(dst) < HeaderSize {
		return ErrHeaderTooShort
	}
	if !h.Op.Valid() {
		return fmt.Errorf("%w: %d", ErrInvalidOp, uint8(h.Op))
	}
	if h.PayloadLen > MaxFramePayload {
		return fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, h.PayloadLen, MaxFramePayload)
	}
	if h.Magic != ([2]byte{}) && h.Magic != MagicBytes {
		return fmt.Errorf("%w: %q", ErrBadMagic, h.Magic)
	}
	if h.Version != 0 && h.Version != ProtocolVersion {
		return fmt.Errorf("%w: %d", ErrBadVersion, h.Version)
	}
	EncodeHeader((*[HeaderSize]byte)(dst[:HeaderSize]), h)
	return nil
}

// DecodeHeader parses and validates a 20-byte canonical little-endian frame
// header from src with zero heap allocations.
func DecodeHeader(src []byte) (Header, error) {
	if len(src) < HeaderSize {
		return Header{}, ErrHeaderTooShort
	}
	var h Header
	h.Magic[0] = src[0]
	h.Magic[1] = src[1]
	if h.Magic != MagicBytes {
		return Header{}, fmt.Errorf("%w: 0x%02x%02x", ErrBadMagic, h.Magic[0], h.Magic[1])
	}
	h.Version = binary.LittleEndian.Uint16(src[2:4])
	if h.Version != ProtocolVersion {
		return Header{}, fmt.Errorf("%w: %d", ErrBadVersion, h.Version)
	}
	h.Op = Op(src[4])
	if !h.Op.Valid() {
		return Header{}, fmt.Errorf("%w: %d", ErrInvalidOp, uint8(h.Op))
	}
	h.Flags = src[5]
	h.HeaderPad = binary.LittleEndian.Uint16(src[6:8])
	h.ReqID = binary.LittleEndian.Uint64(src[8:16])
	h.PayloadLen = binary.LittleEndian.Uint32(src[16:20])
	if h.PayloadLen > MaxFramePayload {
		return Header{}, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, h.PayloadLen, MaxFramePayload)
	}
	return h, nil
}

const smallFrameStackCap = 512

// WriteFrame writes a complete canonical frame (20-byte header + payload) to w
// and returns total bytes written. Small frames coalesce header + payload onto
// a stack buffer so QUIC sends them in a single stream write.
func WriteFrame(w io.Writer, h Header, payload []byte) (int, error) {
	if uint64(len(payload)) > uint64(MaxFramePayload) {
		return 0, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, len(payload), MaxFramePayload)
	}
	if !h.Op.Valid() {
		return 0, fmt.Errorf("%w: %d", ErrInvalidOp, uint8(h.Op))
	}
	h.Magic = MagicBytes
	h.Version = ProtocolVersion
	h.PayloadLen = uint32(len(payload))

	total := HeaderSize + len(payload)
	if total <= smallFrameStackCap {
		var stackBuf [smallFrameStackCap]byte
		EncodeHeader((*[HeaderSize]byte)(stackBuf[:HeaderSize]), h)
		copy(stackBuf[HeaderSize:total], payload)
		return writeFull(w, stackBuf[:total])
	}

	var hdrBuf [HeaderSize]byte
	EncodeHeader(&hdrBuf, h)
	n1, err := writeFull(w, hdrBuf[:])
	if err != nil {
		return n1, err
	}
	if len(payload) == 0 {
		return n1, nil
	}
	n2, err := writeFull(w, payload)
	return n1 + n2, err
}

func writeFull(w io.Writer, p []byte) (int, error) {
	written := 0
	for written < len(p) {
		n, err := w.Write(p[written:])
		written += n
		if err != nil {
			return written, err
		}
		if n == 0 {
			return written, io.ErrShortWrite
		}
	}
	return written, nil
}

// ReadFrame reads a single validated frame from r, enforcing the 16 MiB
// payload ceiling before allocating the payload slice.
func ReadFrame(r io.Reader) (Header, []byte, error) {
	return ReadFrameInto(r, nil)
}

// ReadFrameInto reads a single validated frame from r, reusing buf when its
// capacity is large enough to hold h.PayloadLen.
func ReadFrameInto(r io.Reader, buf []byte) (Header, []byte, error) {
	var hdrBuf [HeaderSize]byte
	if _, err := io.ReadFull(r, hdrBuf[:]); err != nil {
		return Header{}, nil, err
	}
	h, err := DecodeHeader(hdrBuf[:])
	if err != nil {
		return Header{}, nil, err
	}
	if h.PayloadLen == 0 {
		return h, nil, nil
	}
	n := int(h.PayloadLen)
	var payload []byte
	if cap(buf) >= n {
		payload = buf[:n]
	} else {
		payload = make([]byte, n)
	}
	if _, err := io.ReadFull(r, payload); err != nil {
		return Header{}, nil, err
	}
	return h, payload, nil
}
