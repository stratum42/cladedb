// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package wire

import (
	"encoding/binary"
	"fmt"
	"math"
	"sort"
	"time"
	"unicode/utf8"

	"github.com/stratum42/cladedb/pkg/dli"
)

// BitString aliases dli.BitString (which aliases billet/bitfield.BitString under
// Billet and provides a portable MSB-0 bit string under standard Go).
type BitString = dli.BitString

const (
	maxNestDepth = 64
)

// Control, session, DDL, observability, Extension admin, PCB lifecycle, HA,
// and Smart Large Object (LO*) wire payload structs.

// HelloRequest initiates a QUIC session handshake on Stream 0.
type HelloRequest struct {
	ClientName    string
	ClientVersion string
	Features      uint64
}

// HelloResponse replies to HelloRequest with the assigned session ID and caps.
type HelloResponse struct {
	ServerName    string
	ServerVersion string
	SessionID     uint64
	Features      uint64
	MaxFrameBytes uint32
}

// AuthRequest authenticates a QUIC PSB session on Stream 0.
type AuthRequest struct {
	Mechanism string
	Principal string
	Token     []byte
}

// AuthResponse reports the authentication result on Stream 0.
type AuthResponse struct {
	Authenticated bool
	SessionID     uint64
	Principal     string
	Message       string
}

// DDLRequest carries a CladeDB DDL script to apply transactionally on Stream 0.
type DDLRequest struct {
	DDL string
}

// DDLResponse reports the outcome of a DDLRequest.
type DDLResponse struct {
	Status  dli.StatusCode
	Summary string
	Error   string
}

// StatRequest requests live server telemetry matching cladestat/stat flags.
type StatRequest struct {
	Flags string
}

// StatResponse carries canonical binary or formatted telemetry bytes.
type StatResponse struct {
	Status  dli.StatusCode
	Payload []byte
	Error   string
}

// ExtAdminRequest invokes a Extension administrative action on Stream 0.
type ExtAdminRequest struct {
	Action string
	Args   map[string]string
}

// ExtAdminResponse returns Extension administrative output bytes.
type ExtAdminResponse struct {
	Status  dli.StatusCode
	Payload []byte
	Error   string
}

// ReorgAdminRequest invokes an Online Reorganization (OLR) control-plane
// action ("start", "status", "pause", "resume", "abort", "list") on Stream 0.
type ReorgAdminRequest struct {
	Action        string
	TreeName      string
	NewAnchors    uint32
	NewRandomizer string
	UORSize       uint32
	PaceMS        uint32
}

// ReorgAdminResponse returns the outcome and status payload of a ReorgAdminRequest.
type ReorgAdminResponse struct {
	OK      bool
	Message string
	Data    []byte
}

// OpenPCBRequest binds a new bidirectional QUIC stream to a server-declared VIEW.
type OpenPCBRequest struct {
	ViewName string
	Flags    uint32
}

// OpenPCBResponse acknowledges PCB stream creation.
type OpenPCBResponse struct {
	Status   dli.StatusCode
	PCBID    uint64
	ViewName string
	Message  string
}

// ClosePCBRequest cleanly terminates a PCB stream, optionally committing open UOW.
type ClosePCBRequest struct {
	PCBID  uint64
	Commit bool
}

// ClosePCBResponse acknowledges PCB closure.
type ClosePCBResponse struct {
	Status  dli.StatusCode
	Message string
}

// OpenExtStreamRequest opens a protocol-agnostic extension stream multiplexed
// onto a bidirectional stream (1..N) of an authenticated "cladedb-dli/1" QUIC
// session.
type OpenExtStreamRequest struct {
	Protocol string
	ViewName string
	Flags    uint32
	Metadata map[string]string
}

// OpenExtStreamResponse acknowledges opening a multiplexed extension stream.
type OpenExtStreamResponse struct {
	Status   dli.StatusCode
	StreamID uint64
	Protocol string
	Message  string
	Metadata map[string]string
}

// ExtFramePayload carries one protocol-defined framed message on an open
// extension stream (OpExtFrame).
type ExtFramePayload struct {
	Kind  uint16
	Flags uint16
	Data  []byte
}

// HARedirect advises clients to route to the active HA primary address.
type HARedirect struct {
	LeaderAddr string
	Epoch      uint64
	Reason     string
}

// ErrorPayload is carried whenever FlagError is set on any response frame.
type ErrorPayload struct {
	Status  dli.StatusCode
	Code    uint32
	Message string
}

// LOOpenRequest opens or creates a Smart Large Object on a PCB stream.
type LOOpenRequest struct {
	TxID        uint64
	Space       string
	Flags       uint16
	Handle      *dli.LOHandle
	InitialData []byte
}

// LOReadRequest reads a chunk from a Smart Large Object.
type LOReadRequest struct {
	TxID   uint64
	Handle dli.LOHandle
	Offset int64
	Length uint32
}

// LOWriteRequest writes a chunk into a Smart Large Object.
type LOWriteRequest struct {
	TxID   uint64
	Handle dli.LOHandle
	Offset int64
	Data   []byte
}

// LOStatRequest queries metadata for a Smart Large Object handle.
type LOStatRequest struct {
	TxID   uint64
	Handle dli.LOHandle
}

// LOResponse carries the response for OpLOOpen, OpLORead, OpLOWrite, or OpLOStat.
type LOResponse struct {
	Status  dli.StatusCode
	Message string
	TxID    uint64
	Handle  dli.LOHandle
	Data    []byte
	Size    uint64
	EOF     bool
}

// --- low-level canonical little-endian binary writer/reader ---

type encBuf struct {
	b []byte
}

func newEncBuf(capHint int) encBuf {
	if capHint < 64 {
		capHint = 64
	}
	return encBuf{b: make([]byte, 0, capHint)}
}

func (e *encBuf) writeU8(v uint8) {
	e.b = append(e.b, v)
}

func (e *encBuf) writeBool(v bool) {
	if v {
		e.b = append(e.b, 1)
	} else {
		e.b = append(e.b, 0)
	}
}

func (e *encBuf) writeU16(v uint16) {
	e.b = binary.LittleEndian.AppendUint16(e.b, v)
}

func (e *encBuf) writeU32(v uint32) {
	e.b = binary.LittleEndian.AppendUint32(e.b, v)
}

func (e *encBuf) writeU64(v uint64) {
	e.b = binary.LittleEndian.AppendUint64(e.b, v)
}

func (e *encBuf) writeI64(v int64) {
	e.b = binary.LittleEndian.AppendUint64(e.b, uint64(v))
}

func (e *encBuf) writeF64(v float64) {
	bits := canonNaNBits(math.Float64bits(v))
	e.b = binary.LittleEndian.AppendUint64(e.b, bits)
}

func (e *encBuf) writeDec128(v dli.Dec128) {
	raw := dli.Dec128ToBID128Bytes(v)
	e.b = append(e.b, raw[:]...)
}

func (e *encBuf) writeString(s string) error {
	if !utf8.ValidString(s) {
		return ErrInvalidUTF8
	}
	if uint64(len(s)) > uint64(MaxFramePayload) {
		return ErrFrameTooLarge
	}
	e.writeU32(uint32(len(s)))
	e.b = append(e.b, s...)
	return nil
}

func (e *encBuf) writeBytes(p []byte) error {
	if uint64(len(p)) > uint64(MaxFramePayload) {
		return ErrFrameTooLarge
	}
	e.writeU32(uint32(len(p)))
	e.b = append(e.b, p...)
	return nil
}

func (e *encBuf) bytes() ([]byte, error) {
	if uint64(len(e.b)) > uint64(MaxFramePayload) {
		return nil, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, len(e.b), MaxFramePayload)
	}
	return e.b, nil
}

type decBuf struct {
	b   []byte
	pos int
}

func newDecBuf(b []byte) (decBuf, error) {
	if uint64(len(b)) > uint64(MaxFramePayload) {
		return decBuf{}, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, len(b), MaxFramePayload)
	}
	return decBuf{b: b}, nil
}

func (d *decBuf) rem() int {
	return len(d.b) - d.pos
}

func (d *decBuf) checkDone() error {
	if d.pos != len(d.b) {
		return fmt.Errorf("%w: %d bytes left", ErrTrailingBytes, len(d.b)-d.pos)
	}
	return nil
}

func (d *decBuf) readU8() (uint8, error) {
	if d.rem() < 1 {
		return 0, ErrTruncated
	}
	v := d.b[d.pos]
	d.pos++
	return v, nil
}

func (d *decBuf) readBool() (bool, error) {
	v, err := d.readU8()
	if err != nil {
		return false, err
	}
	if v > 1 {
		return false, fmt.Errorf("wire: invalid boolean byte %d", v)
	}
	return v == 1, nil
}

func (d *decBuf) readU16() (uint16, error) {
	if d.rem() < 2 {
		return 0, ErrTruncated
	}
	v := binary.LittleEndian.Uint16(d.b[d.pos : d.pos+2])
	d.pos += 2
	return v, nil
}

func (d *decBuf) readU32() (uint32, error) {
	if d.rem() < 4 {
		return 0, ErrTruncated
	}
	v := binary.LittleEndian.Uint32(d.b[d.pos : d.pos+4])
	d.pos += 4
	return v, nil
}

func (d *decBuf) readU64() (uint64, error) {
	if d.rem() < 8 {
		return 0, ErrTruncated
	}
	v := binary.LittleEndian.Uint64(d.b[d.pos : d.pos+8])
	d.pos += 8
	return v, nil
}

func (d *decBuf) readI64() (int64, error) {
	v, err := d.readU64()
	return int64(v), err
}

func (d *decBuf) readF64() (float64, error) {
	bits, err := d.readU64()
	if err != nil {
		return 0, err
	}
	return math.Float64frombits(canonNaNBits(bits)), nil
}

func (d *decBuf) readDec128() (dli.Dec128, error) {
	if d.rem() < 16 {
		return dli.Dec128Zero, ErrTruncated
	}
	var raw [16]byte
	copy(raw[:], d.b[d.pos:d.pos+16])
	d.pos += 16
	return dli.Dec128FromBID128Bytes(raw), nil
}

func (d *decBuf) readString() (string, error) {
	n, err := d.readU32()
	if err != nil {
		return "", err
	}
	if uint64(n) > uint64(d.rem()) {
		return "", ErrTruncated
	}
	if n == 0 {
		return "", nil
	}
	slice := d.b[d.pos : d.pos+int(n)]
	if !utf8.Valid(slice) {
		return "", ErrInvalidUTF8
	}
	d.pos += int(n)
	return string(slice), nil
}

func (d *decBuf) readBytes() ([]byte, error) {
	n, err := d.readU32()
	if err != nil {
		return nil, err
	}
	if uint64(n) > uint64(d.rem()) {
		return nil, ErrTruncated
	}
	if n == 0 {
		return nil, nil
	}
	out := make([]byte, int(n))
	copy(out, d.b[d.pos:d.pos+int(n)])
	d.pos += int(n)
	return out, nil
}

// --- compact enum encoders for dli.Verb, CompareOp, LogicOp, AnalyzeOp ---

func verbToByte(v dli.Verb) (uint8, error) {
	switch v {
	case "":
		return 0, nil
	case dli.VerbGU:
		return 1, nil
	case dli.VerbGN:
		return 2, nil
	case dli.VerbGNP:
		return 3, nil
	case dli.VerbGHU:
		return 4, nil
	case dli.VerbGHN:
		return 5, nil
	case dli.VerbGHNP:
		return 6, nil
	case dli.VerbISRT:
		return 7, nil
	case dli.VerbREPL:
		return 8, nil
	case dli.VerbDLET:
		return 9, nil
	case dli.VerbSYNC:
		return 10, nil
	case dli.VerbROLB:
		return 11, nil
	case dli.VerbLOOpen:
		return 12, nil
	case dli.VerbLORead:
		return 13, nil
	case dli.VerbLOWrite:
		return 14, nil
	case dli.VerbLOStat:
		return 15, nil
	case dli.VerbAnalyze:
		return 16, nil
	default:
		return 0, fmt.Errorf("wire: invalid DL/I verb %q", v)
	}
}

func byteToVerb(b uint8) (dli.Verb, error) {
	switch b {
	case 0:
		return "", nil
	case 1:
		return dli.VerbGU, nil
	case 2:
		return dli.VerbGN, nil
	case 3:
		return dli.VerbGNP, nil
	case 4:
		return dli.VerbGHU, nil
	case 5:
		return dli.VerbGHN, nil
	case 6:
		return dli.VerbGHNP, nil
	case 7:
		return dli.VerbISRT, nil
	case 8:
		return dli.VerbREPL, nil
	case 9:
		return dli.VerbDLET, nil
	case 10:
		return dli.VerbSYNC, nil
	case 11:
		return dli.VerbROLB, nil
	case 12:
		return dli.VerbLOOpen, nil
	case 13:
		return dli.VerbLORead, nil
	case 14:
		return dli.VerbLOWrite, nil
	case 15:
		return dli.VerbLOStat, nil
	case 16:
		return dli.VerbAnalyze, nil
	default:
		return "", fmt.Errorf("wire: invalid verb tag %d", b)
	}
}

func compareOpToByte(op dli.CompareOp) (uint8, error) {
	switch op {
	case dli.OpEq:
		return 1, nil
	case dli.OpNe:
		return 2, nil
	case dli.OpLt:
		return 3, nil
	case dli.OpLe:
		return 4, nil
	case dli.OpGt:
		return 5, nil
	case dli.OpGe:
		return 6, nil
	case dli.OpIn:
		return 7, nil
	case dli.OpMatch:
		return 8, nil
	default:
		return 0, fmt.Errorf("wire: invalid CompareOp %q", op)
	}
}

func byteToCompareOp(b uint8) (dli.CompareOp, error) {
	switch b {
	case 1:
		return dli.OpEq, nil
	case 2:
		return dli.OpNe, nil
	case 3:
		return dli.OpLt, nil
	case 4:
		return dli.OpLe, nil
	case 5:
		return dli.OpGt, nil
	case 6:
		return dli.OpGe, nil
	case 7:
		return dli.OpIn, nil
	case 8:
		return dli.OpMatch, nil
	default:
		return "", fmt.Errorf("wire: invalid CompareOp tag %d", b)
	}
}

func analyzeOpToByte(op dli.AnalyzeOp) (uint8, error) {
	switch op {
	case dli.OpSum:
		return 1, nil
	case dli.OpDot:
		return 2, nil
	case dli.OpMin:
		return 3, nil
	case dli.OpMax:
		return 4, nil
	case dli.OpAvg:
		return 5, nil
	case dli.OpCount:
		return 6, nil
	case dli.OpFilterCount:
		return 7, nil
	case dli.OpTopKDotI8:
		return 8, nil
	default:
		return 0, fmt.Errorf("wire: invalid AnalyzeOp %q", op)
	}
}

func byteToAnalyzeOp(b uint8) (dli.AnalyzeOp, error) {
	switch b {
	case 1:
		return dli.OpSum, nil
	case 2:
		return dli.OpDot, nil
	case 3:
		return dli.OpMin, nil
	case 4:
		return dli.OpMax, nil
	case 5:
		return dli.OpAvg, nil
	case 6:
		return dli.OpCount, nil
	case 7:
		return dli.OpFilterCount, nil
	case 8:
		return dli.OpTopKDotI8, nil
	default:
		return "", fmt.Errorf("wire: invalid AnalyzeOp tag %d", b)
	}
}

// --- tagged dynamic value encoding (zero-JSON, lossless for all CladeDB & Billet types) ---

const (
	valTagNull      uint8 = 0
	valTagBool      uint8 = 1
	valTagInt64     uint8 = 2
	valTagUint64    uint8 = 3
	valTagFloat64   uint8 = 4
	valTagString    uint8 = 5
	valTagBytes     uint8 = 6
	valTagDec128    uint8 = 7
	valTagLOHandle  uint8 = 8
	valTagLinkPtr   uint8 = 9
	valTagRID       uint8 = 10
	valTagBitString uint8 = 11
	valTagTime      uint8 = 12
	valTagUUID      uint8 = 13
	valTagList      uint8 = 14
)

func (e *encBuf) writeAny(v any, depth int) error {
	if depth > maxNestDepth {
		return ErrDepthExceeded
	}
	switch x := v.(type) {
	case nil:
		e.writeU8(valTagNull)
	case bool:
		e.writeU8(valTagBool)
		e.writeBool(x)
	case int:
		e.writeU8(valTagInt64)
		e.writeI64(int64(x))
	case int8:
		e.writeU8(valTagInt64)
		e.writeI64(int64(x))
	case int16:
		e.writeU8(valTagInt64)
		e.writeI64(int64(x))
	case int32:
		e.writeU8(valTagInt64)
		e.writeI64(int64(x))
	case int64:
		e.writeU8(valTagInt64)
		e.writeI64(x)
	case uint:
		e.writeU8(valTagUint64)
		e.writeU64(uint64(x))
	case uint8:
		e.writeU8(valTagUint64)
		e.writeU64(uint64(x))
	case uint16:
		e.writeU8(valTagUint64)
		e.writeU64(uint64(x))
	case uint32:
		e.writeU8(valTagUint64)
		e.writeU64(uint64(x))
	case uint64:
		e.writeU8(valTagUint64)
		e.writeU64(x)
	case float32:
		e.writeU8(valTagFloat64)
		e.writeF64(float64(x))
	case float64:
		e.writeU8(valTagFloat64)
		e.writeF64(x)
	case string:
		e.writeU8(valTagString)
		return e.writeString(x)
	case []byte:
		e.writeU8(valTagBytes)
		return e.writeBytes(x)
	case dli.Dec128:
		e.writeU8(valTagDec128)
		e.writeDec128(x)
	case *dli.Dec128:
		if x == nil {
			e.writeU8(valTagNull)
		} else {
			e.writeU8(valTagDec128)
			e.writeDec128(*x)
		}
	case dli.LOHandle:
		e.writeU8(valTagLOHandle)
		raw := x.Marshal24()
		e.b = append(e.b, raw[:]...)
	case *dli.LOHandle:
		if x == nil {
			e.writeU8(valTagNull)
		} else {
			e.writeU8(valTagLOHandle)
			raw := x.Marshal24()
			e.b = append(e.b, raw[:]...)
		}
	case dli.LinkPtr:
		e.writeU8(valTagLinkPtr)
		raw := x.Marshal20()
		e.b = append(e.b, raw[:]...)
	case *dli.LinkPtr:
		if x == nil {
			e.writeU8(valTagNull)
		} else {
			e.writeU8(valTagLinkPtr)
			raw := x.Marshal20()
			e.b = append(e.b, raw[:]...)
		}
	case dli.RID:
		e.writeU8(valTagRID)
		raw := x.Marshal12()
		e.b = append(e.b, raw[:]...)
	case *dli.RID:
		if x == nil {
			e.writeU8(valTagNull)
		} else {
			e.writeU8(valTagRID)
			raw := x.Marshal12()
			e.b = append(e.b, raw[:]...)
		}
	case dli.BitString:
		e.writeU8(valTagBitString)
		e.writeU32(uint32(x.Len()))
		return e.writeBytes(x.Bytes())
	case *dli.BitString:
		if x == nil {
			e.writeU8(valTagNull)
		} else {
			e.writeU8(valTagBitString)
			e.writeU32(uint32(x.Len()))
			return e.writeBytes(x.Bytes())
		}
	case time.Time:
		e.writeU8(valTagTime)
		e.writeI64(x.UTC().UnixNano())
	case [16]byte:
		e.writeU8(valTagUUID)
		e.b = append(e.b, x[:]...)
	case []any:
		e.writeU8(valTagList)
		e.writeU32(uint32(len(x)))
		for _, item := range x {
			if err := e.writeAny(item, depth+1); err != nil {
				return err
			}
		}
	case []string:
		e.writeU8(valTagList)
		e.writeU32(uint32(len(x)))
		for _, item := range x {
			if err := e.writeAny(item, depth+1); err != nil {
				return err
			}
		}
	case []int64:
		e.writeU8(valTagList)
		e.writeU32(uint32(len(x)))
		for _, item := range x {
			if err := e.writeAny(item, depth+1); err != nil {
				return err
			}
		}
	case []uint64:
		e.writeU8(valTagList)
		e.writeU32(uint32(len(x)))
		for _, item := range x {
			if err := e.writeAny(item, depth+1); err != nil {
				return err
			}
		}
	case []float64:
		e.writeU8(valTagList)
		e.writeU32(uint32(len(x)))
		for _, item := range x {
			if err := e.writeAny(item, depth+1); err != nil {
				return err
			}
		}
	case []dli.Dec128:
		e.writeU8(valTagList)
		e.writeU32(uint32(len(x)))
		for _, item := range x {
			if err := e.writeAny(item, depth+1); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("%w: %T", ErrInvalidValueTag, v)
	}
	return nil
}

func (d *decBuf) readAny(depth int) (any, error) {
	if depth > maxNestDepth {
		return nil, ErrDepthExceeded
	}
	tag, err := d.readU8()
	if err != nil {
		return nil, err
	}
	switch tag {
	case valTagNull:
		return nil, nil
	case valTagBool:
		return d.readBool()
	case valTagInt64:
		return d.readI64()
	case valTagUint64:
		return d.readU64()
	case valTagFloat64:
		return d.readF64()
	case valTagString:
		return d.readString()
	case valTagBytes:
		return d.readBytes()
	case valTagDec128:
		return d.readDec128()
	case valTagLOHandle:
		if d.rem() < dli.LOHandleSize {
			return nil, ErrTruncated
		}
		h, err := dli.UnmarshalLOHandle24(d.b[d.pos : d.pos+dli.LOHandleSize])
		if err != nil {
			return nil, err
		}
		d.pos += dli.LOHandleSize
		return h, nil
	case valTagLinkPtr:
		if d.rem() < dli.LinkPtrSize {
			return nil, ErrTruncated
		}
		p, err := dli.UnmarshalLinkPtr20(d.b[d.pos : d.pos+dli.LinkPtrSize])
		if err != nil {
			return nil, err
		}
		d.pos += dli.LinkPtrSize
		return p, nil
	case valTagRID:
		if d.rem() < dli.RIDSize {
			return nil, ErrTruncated
		}
		r, err := dli.UnmarshalRID12(d.b[d.pos : d.pos+dli.RIDSize])
		if err != nil {
			return nil, err
		}
		d.pos += dli.RIDSize
		return r, nil
	case valTagBitString:
		nbits, err := d.readU32()
		if err != nil {
			return nil, err
		}
		raw, err := d.readBytes()
		if err != nil {
			return nil, err
		}
		if uint64(nbits) > uint64(len(raw))*8 {
			return nil, ErrTruncated
		}
		return dli.BitStringFromBytes(raw, int(nbits)), nil
	case valTagTime:
		ns, err := d.readI64()
		if err != nil {
			return nil, err
		}
		return time.Unix(0, ns).UTC(), nil
	case valTagUUID:
		if d.rem() < 16 {
			return nil, ErrTruncated
		}
		var u [16]byte
		copy(u[:], d.b[d.pos:d.pos+16])
		d.pos += 16
		return u, nil
	case valTagList:
		n, err := d.readU32()
		if err != nil {
			return nil, err
		}
		if uint64(n) > uint64(d.rem()) {
			return nil, ErrTruncated
		}
		out := make([]any, int(n))
		for i := range out {
			v, err := d.readAny(depth + 1)
			if err != nil {
				return nil, err
			}
			out[i] = v
		}
		return out, nil
	default:
		return nil, fmt.Errorf("%w: %d", ErrInvalidValueTag, tag)
	}
}

func (e *encBuf) writeFieldMap(m map[string]any) error {
	if len(m) == 0 {
		e.writeU32(0)
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	e.writeU32(uint32(len(keys)))
	for _, k := range keys {
		if err := e.writeString(k); err != nil {
			return err
		}
		if err := e.writeAny(m[k], 0); err != nil {
			return err
		}
	}
	return nil
}

func (d *decBuf) readFieldMap() (map[string]any, error) {
	n, err := d.readU32()
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}
	// Each entry consumes at least 4 bytes (key len) + 1 byte (val tag).
	if uint64(n)*5 > uint64(d.rem()) {
		return nil, ErrTruncated
	}
	out := make(map[string]any, int(n))
	for i := uint32(0); i < n; i++ {
		k, err := d.readString()
		if err != nil {
			return nil, err
		}
		v, err := d.readAny(0)
		if err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, nil
}

func (e *encBuf) writeStringMap(m map[string]string) error {
	if len(m) == 0 {
		e.writeU32(0)
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	e.writeU32(uint32(len(keys)))
	for _, k := range keys {
		if err := e.writeString(k); err != nil {
			return err
		}
		if err := e.writeString(m[k]); err != nil {
			return err
		}
	}
	return nil
}

func (d *decBuf) readStringMap() (map[string]string, error) {
	n, err := d.readU32()
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}
	if uint64(n)*8 > uint64(d.rem()) {
		return nil, ErrTruncated
	}
	out := make(map[string]string, int(n))
	for i := uint32(0); i < n; i++ {
		k, err := d.readString()
		if err != nil {
			return nil, err
		}
		v, err := d.readString()
		if err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, nil
}

// --- QualExpr, SSA, SegmentData, ExecTrace helpers ---

const (
	qualTagNil  uint8 = 0
	qualTagLeaf uint8 = 1
	qualTagAnd  uint8 = 2
	qualTagOr   uint8 = 3
)

func (e *encBuf) writeQualExpr(q *dli.QualExpr, depth int) error {
	if depth > maxNestDepth {
		return ErrDepthExceeded
	}
	if q == nil {
		e.writeU8(qualTagNil)
		return nil
	}
	switch q.Op {
	case dli.LogicNone:
		if q.Pred == nil {
			e.writeU8(qualTagNil)
			return nil
		}
		e.writeU8(qualTagLeaf)
		if err := e.writeString(q.Pred.Field); err != nil {
			return err
		}
		opByte, err := compareOpToByte(q.Pred.Op)
		if err != nil {
			return err
		}
		e.writeU8(opByte)
		return e.writeAny(q.Pred.Value, depth+1)
	case dli.LogicAnd:
		e.writeU8(qualTagAnd)
		if err := e.writeQualExpr(q.Left, depth+1); err != nil {
			return err
		}
		return e.writeQualExpr(q.Right, depth+1)
	case dli.LogicOr:
		e.writeU8(qualTagOr)
		if err := e.writeQualExpr(q.Left, depth+1); err != nil {
			return err
		}
		return e.writeQualExpr(q.Right, depth+1)
	default:
		return fmt.Errorf("wire: invalid QualExpr LogicOp %q", q.Op)
	}
}

func (d *decBuf) readQualExpr(depth int) (*dli.QualExpr, error) {
	if depth > maxNestDepth {
		return nil, ErrDepthExceeded
	}
	tag, err := d.readU8()
	if err != nil {
		return nil, err
	}
	switch tag {
	case qualTagNil:
		return nil, nil
	case qualTagLeaf:
		field, err := d.readString()
		if err != nil {
			return nil, err
		}
		opByte, err := d.readU8()
		if err != nil {
			return nil, err
		}
		op, err := byteToCompareOp(opByte)
		if err != nil {
			return nil, err
		}
		val, err := d.readAny(depth + 1)
		if err != nil {
			return nil, err
		}
		return dli.PredExpr(field, op, val), nil
	case qualTagAnd:
		left, err := d.readQualExpr(depth + 1)
		if err != nil {
			return nil, err
		}
		right, err := d.readQualExpr(depth + 1)
		if err != nil {
			return nil, err
		}
		return dli.And(left, right), nil
	case qualTagOr:
		left, err := d.readQualExpr(depth + 1)
		if err != nil {
			return nil, err
		}
		right, err := d.readQualExpr(depth + 1)
		if err != nil {
			return nil, err
		}
		return dli.Or(left, right), nil
	default:
		return nil, fmt.Errorf("wire: invalid QualExpr tag %d", tag)
	}
}

func (e *encBuf) writeSSA(s dli.SSA) error {
	if err := e.writeString(s.Segment); err != nil {
		return err
	}
	e.writeU16(uint16(s.Cmds))
	if err := e.writeString(s.IndexName); err != nil {
		return err
	}
	return e.writeQualExpr(s.Qual, 0)
}

func (d *decBuf) readSSA() (dli.SSA, error) {
	seg, err := d.readString()
	if err != nil {
		return dli.SSA{}, err
	}
	cmds, err := d.readU16()
	if err != nil {
		return dli.SSA{}, err
	}
	idx, err := d.readString()
	if err != nil {
		return dli.SSA{}, err
	}
	qual, err := d.readQualExpr(0)
	if err != nil {
		return dli.SSA{}, err
	}
	return dli.SSA{
		Segment:   seg,
		Cmds:      dli.CmdCode(cmds),
		IndexName: idx,
		Qual:      qual,
	}, nil
}

func (e *encBuf) writeSegmentData(seg dli.SegmentData) error {
	if err := e.writeString(seg.Segment); err != nil {
		return err
	}
	rid := seg.RID.Marshal12()
	e.b = append(e.b, rid[:]...)
	e.writeU16(seg.SchemaGen)
	if err := e.writeBytes(seg.Raw); err != nil {
		return err
	}
	return e.writeFieldMap(seg.Fields)
}

func (d *decBuf) readSegmentData() (dli.SegmentData, error) {
	segName, err := d.readString()
	if err != nil {
		return dli.SegmentData{}, err
	}
	if d.rem() < dli.RIDSize {
		return dli.SegmentData{}, ErrTruncated
	}
	rid, err := dli.UnmarshalRID12(d.b[d.pos : d.pos+dli.RIDSize])
	if err != nil {
		return dli.SegmentData{}, err
	}
	d.pos += dli.RIDSize
	gen, err := d.readU16()
	if err != nil {
		return dli.SegmentData{}, err
	}
	raw, err := d.readBytes()
	if err != nil {
		return dli.SegmentData{}, err
	}
	fields, err := d.readFieldMap()
	if err != nil {
		return dli.SegmentData{}, err
	}
	return dli.SegmentData{
		Segment:   segName,
		RID:       rid,
		SchemaGen: gen,
		Raw:       raw,
		Fields:    fields,
	}, nil
}

func (e *encBuf) writeOptLOHandle(h *dli.LOHandle) {
	if h == nil {
		e.writeBool(false)
		return
	}
	e.writeBool(true)
	raw := h.Marshal24()
	e.b = append(e.b, raw[:]...)
}

func (d *decBuf) readOptLOHandle() (*dli.LOHandle, error) {
	has, err := d.readBool()
	if err != nil {
		return nil, err
	}
	if !has {
		return nil, nil
	}
	if d.rem() < dli.LOHandleSize {
		return nil, ErrTruncated
	}
	h, err := dli.UnmarshalLOHandle24(d.b[d.pos : d.pos+dli.LOHandleSize])
	if err != nil {
		return nil, err
	}
	d.pos += dli.LOHandleSize
	return &h, nil
}

func (e *encBuf) writeExecTrace(t dli.ExecTrace) error {
	e.writeU32(t.PagesRead)
	e.writeU32(t.RAAHits)
	e.writeU32(t.OverflowHops)
	if err := e.writeString(t.IndexUsed); err != nil {
		return err
	}
	if err := e.writeString(t.BladeUsed); err != nil {
		return err
	}
	e.writeU64(t.LatencyNS)
	return e.writeString(t.Isolation)
}

func (d *decBuf) readExecTrace() (dli.ExecTrace, error) {
	var t dli.ExecTrace
	var err error
	if t.PagesRead, err = d.readU32(); err != nil {
		return t, err
	}
	if t.RAAHits, err = d.readU32(); err != nil {
		return t, err
	}
	if t.OverflowHops, err = d.readU32(); err != nil {
		return t, err
	}
	if t.IndexUsed, err = d.readString(); err != nil {
		return t, err
	}
	if t.BladeUsed, err = d.readString(); err != nil {
		return t, err
	}
	if t.LatencyNS, err = d.readU64(); err != nil {
		return t, err
	}
	if t.Isolation, err = d.readString(); err != nil {
		return t, err
	}
	return t, nil
}

// --- Public binary encoders & decoders ---

// EncodeHelloRequest serializes a HelloRequest.
func EncodeHelloRequest(r *HelloRequest) ([]byte, error) {
	e := newEncBuf(64)
	if err := e.writeString(r.ClientName); err != nil {
		return nil, err
	}
	if err := e.writeString(r.ClientVersion); err != nil {
		return nil, err
	}
	e.writeU64(r.Features)
	return e.bytes()
}

// DecodeHelloRequest deserializes a HelloRequest.
func DecodeHelloRequest(b []byte) (*HelloRequest, error) {
	d, err := newDecBuf(b)
	if err != nil {
		return nil, err
	}
	r := &HelloRequest{}
	if r.ClientName, err = d.readString(); err != nil {
		return nil, err
	}
	if r.ClientVersion, err = d.readString(); err != nil {
		return nil, err
	}
	if r.Features, err = d.readU64(); err != nil {
		return nil, err
	}
	if err := d.checkDone(); err != nil {
		return nil, err
	}
	return r, nil
}

// EncodeHelloResponse serializes a HelloResponse.
func EncodeHelloResponse(r *HelloResponse) ([]byte, error) {
	e := newEncBuf(64)
	if err := e.writeString(r.ServerName); err != nil {
		return nil, err
	}
	if err := e.writeString(r.ServerVersion); err != nil {
		return nil, err
	}
	e.writeU64(r.SessionID)
	e.writeU64(r.Features)
	e.writeU32(r.MaxFrameBytes)
	return e.bytes()
}

// DecodeHelloResponse deserializes a HelloResponse.
func DecodeHelloResponse(b []byte) (*HelloResponse, error) {
	d, err := newDecBuf(b)
	if err != nil {
		return nil, err
	}
	r := &HelloResponse{}
	if r.ServerName, err = d.readString(); err != nil {
		return nil, err
	}
	if r.ServerVersion, err = d.readString(); err != nil {
		return nil, err
	}
	if r.SessionID, err = d.readU64(); err != nil {
		return nil, err
	}
	if r.Features, err = d.readU64(); err != nil {
		return nil, err
	}
	if r.MaxFrameBytes, err = d.readU32(); err != nil {
		return nil, err
	}
	if err := d.checkDone(); err != nil {
		return nil, err
	}
	return r, nil
}

// EncodeAuthRequest serializes an AuthRequest.
func EncodeAuthRequest(r *AuthRequest) ([]byte, error) {
	e := newEncBuf(64 + len(r.Token))
	if err := e.writeString(r.Mechanism); err != nil {
		return nil, err
	}
	if err := e.writeString(r.Principal); err != nil {
		return nil, err
	}
	if err := e.writeBytes(r.Token); err != nil {
		return nil, err
	}
	return e.bytes()
}

// DecodeAuthRequest deserializes an AuthRequest.
func DecodeAuthRequest(b []byte) (*AuthRequest, error) {
	d, err := newDecBuf(b)
	if err != nil {
		return nil, err
	}
	r := &AuthRequest{}
	if r.Mechanism, err = d.readString(); err != nil {
		return nil, err
	}
	if r.Principal, err = d.readString(); err != nil {
		return nil, err
	}
	if r.Token, err = d.readBytes(); err != nil {
		return nil, err
	}
	if err := d.checkDone(); err != nil {
		return nil, err
	}
	return r, nil
}

// EncodeAuthResponse serializes an AuthResponse.
func EncodeAuthResponse(r *AuthResponse) ([]byte, error) {
	e := newEncBuf(64)
	e.writeBool(r.Authenticated)
	e.writeU64(r.SessionID)
	if err := e.writeString(r.Principal); err != nil {
		return nil, err
	}
	if err := e.writeString(r.Message); err != nil {
		return nil, err
	}
	return e.bytes()
}

// DecodeAuthResponse deserializes an AuthResponse.
func DecodeAuthResponse(b []byte) (*AuthResponse, error) {
	d, err := newDecBuf(b)
	if err != nil {
		return nil, err
	}
	r := &AuthResponse{}
	if r.Authenticated, err = d.readBool(); err != nil {
		return nil, err
	}
	if r.SessionID, err = d.readU64(); err != nil {
		return nil, err
	}
	if r.Principal, err = d.readString(); err != nil {
		return nil, err
	}
	if r.Message, err = d.readString(); err != nil {
		return nil, err
	}
	if err := d.checkDone(); err != nil {
		return nil, err
	}
	return r, nil
}

// EncodeDDLRequest serializes a DDLRequest.
func EncodeDDLRequest(r *DDLRequest) ([]byte, error) {
	e := newEncBuf(8 + len(r.DDL))
	if err := e.writeString(r.DDL); err != nil {
		return nil, err
	}
	return e.bytes()
}

// DecodeDDLRequest deserializes a DDLRequest.
func DecodeDDLRequest(b []byte) (*DDLRequest, error) {
	d, err := newDecBuf(b)
	if err != nil {
		return nil, err
	}
	r := &DDLRequest{}
	if r.DDL, err = d.readString(); err != nil {
		return nil, err
	}
	if err := d.checkDone(); err != nil {
		return nil, err
	}
	return r, nil
}

// EncodeDDLResponse serializes a DDLResponse.
func EncodeDDLResponse(r *DDLResponse) ([]byte, error) {
	e := newEncBuf(32 + len(r.Summary) + len(r.Error))
	if err := e.writeString(string(r.Status)); err != nil {
		return nil, err
	}
	if err := e.writeString(r.Summary); err != nil {
		return nil, err
	}
	if err := e.writeString(r.Error); err != nil {
		return nil, err
	}
	return e.bytes()
}

// DecodeDDLResponse deserializes a DDLResponse.
func DecodeDDLResponse(b []byte) (*DDLResponse, error) {
	d, err := newDecBuf(b)
	if err != nil {
		return nil, err
	}
	r := &DDLResponse{}
	s, err := d.readString()
	if err != nil {
		return nil, err
	}
	r.Status = dli.StatusCode(s)
	if r.Summary, err = d.readString(); err != nil {
		return nil, err
	}
	if r.Error, err = d.readString(); err != nil {
		return nil, err
	}
	if err := d.checkDone(); err != nil {
		return nil, err
	}
	return r, nil
}

// EncodeStatRequest serializes an StatRequest.
func EncodeStatRequest(r *StatRequest) ([]byte, error) {
	e := newEncBuf(16 + len(r.Flags))
	if err := e.writeString(r.Flags); err != nil {
		return nil, err
	}
	return e.bytes()
}

// DecodeStatRequest deserializes an StatRequest.
func DecodeStatRequest(b []byte) (*StatRequest, error) {
	d, err := newDecBuf(b)
	if err != nil {
		return nil, err
	}
	r := &StatRequest{}
	if r.Flags, err = d.readString(); err != nil {
		return nil, err
	}
	if err := d.checkDone(); err != nil {
		return nil, err
	}
	return r, nil
}

// EncodeStatResponse serializes an StatResponse.
func EncodeStatResponse(r *StatResponse) ([]byte, error) {
	e := newEncBuf(32 + len(r.Payload) + len(r.Error))
	if err := e.writeString(string(r.Status)); err != nil {
		return nil, err
	}
	if err := e.writeBytes(r.Payload); err != nil {
		return nil, err
	}
	if err := e.writeString(r.Error); err != nil {
		return nil, err
	}
	return e.bytes()
}

// DecodeStatResponse deserializes an StatResponse.
func DecodeStatResponse(b []byte) (*StatResponse, error) {
	d, err := newDecBuf(b)
	if err != nil {
		return nil, err
	}
	r := &StatResponse{}
	s, err := d.readString()
	if err != nil {
		return nil, err
	}
	r.Status = dli.StatusCode(s)
	if r.Payload, err = d.readBytes(); err != nil {
		return nil, err
	}
	if r.Error, err = d.readString(); err != nil {
		return nil, err
	}
	if err := d.checkDone(); err != nil {
		return nil, err
	}
	return r, nil
}

// EncodeExtAdminRequest serializes a ExtAdminRequest.
func EncodeExtAdminRequest(r *ExtAdminRequest) ([]byte, error) {
	e := newEncBuf(64)
	if err := e.writeString(r.Action); err != nil {
		return nil, err
	}
	if err := e.writeStringMap(r.Args); err != nil {
		return nil, err
	}
	return e.bytes()
}

// DecodeExtAdminRequest deserializes a ExtAdminRequest.
func DecodeExtAdminRequest(b []byte) (*ExtAdminRequest, error) {
	d, err := newDecBuf(b)
	if err != nil {
		return nil, err
	}
	r := &ExtAdminRequest{}
	if r.Action, err = d.readString(); err != nil {
		return nil, err
	}
	if r.Args, err = d.readStringMap(); err != nil {
		return nil, err
	}
	if err := d.checkDone(); err != nil {
		return nil, err
	}
	return r, nil
}

// EncodeExtAdminResponse serializes a ExtAdminResponse.
func EncodeExtAdminResponse(r *ExtAdminResponse) ([]byte, error) {
	e := newEncBuf(32 + len(r.Payload) + len(r.Error))
	if err := e.writeString(string(r.Status)); err != nil {
		return nil, err
	}
	if err := e.writeBytes(r.Payload); err != nil {
		return nil, err
	}
	if err := e.writeString(r.Error); err != nil {
		return nil, err
	}
	return e.bytes()
}

// DecodeExtAdminResponse deserializes a ExtAdminResponse.
func DecodeExtAdminResponse(b []byte) (*ExtAdminResponse, error) {
	d, err := newDecBuf(b)
	if err != nil {
		return nil, err
	}
	r := &ExtAdminResponse{}
	s, err := d.readString()
	if err != nil {
		return nil, err
	}
	r.Status = dli.StatusCode(s)
	if r.Payload, err = d.readBytes(); err != nil {
		return nil, err
	}
	if r.Error, err = d.readString(); err != nil {
		return nil, err
	}
	if err := d.checkDone(); err != nil {
		return nil, err
	}
	return r, nil
}

// EncodeReorgAdminRequest serializes a ReorgAdminRequest into canonical LE binary form.
func EncodeReorgAdminRequest(r *ReorgAdminRequest) ([]byte, error) {
	if r == nil {
		return nil, fmt.Errorf("wire: nil ReorgAdminRequest")
	}
	e := newEncBuf(48 + len(r.Action) + len(r.TreeName) + len(r.NewRandomizer))
	if err := e.writeString(r.Action); err != nil {
		return nil, err
	}
	if err := e.writeString(r.TreeName); err != nil {
		return nil, err
	}
	e.writeU32(r.NewAnchors)
	if err := e.writeString(r.NewRandomizer); err != nil {
		return nil, err
	}
	e.writeU32(r.UORSize)
	e.writeU32(r.PaceMS)
	return e.bytes()
}

// DecodeReorgAdminRequest deserializes a canonical LE ReorgAdminRequest payload.
func DecodeReorgAdminRequest(b []byte) (*ReorgAdminRequest, error) {
	d, err := newDecBuf(b)
	if err != nil {
		return nil, err
	}
	r := &ReorgAdminRequest{}
	if r.Action, err = d.readString(); err != nil {
		return nil, err
	}
	if r.TreeName, err = d.readString(); err != nil {
		return nil, err
	}
	if r.NewAnchors, err = d.readU32(); err != nil {
		return nil, err
	}
	if r.NewRandomizer, err = d.readString(); err != nil {
		return nil, err
	}
	if r.UORSize, err = d.readU32(); err != nil {
		return nil, err
	}
	if r.PaceMS, err = d.readU32(); err != nil {
		return nil, err
	}
	if err := d.checkDone(); err != nil {
		return nil, err
	}
	return r, nil
}

// EncodeReorgAdminResponse serializes a ReorgAdminResponse into canonical LE binary form.
func EncodeReorgAdminResponse(r *ReorgAdminResponse) ([]byte, error) {
	if r == nil {
		return nil, fmt.Errorf("wire: nil ReorgAdminResponse")
	}
	e := newEncBuf(24 + len(r.Message) + len(r.Data))
	e.writeBool(r.OK)
	if err := e.writeString(r.Message); err != nil {
		return nil, err
	}
	if err := e.writeBytes(r.Data); err != nil {
		return nil, err
	}
	return e.bytes()
}

// DecodeReorgAdminResponse deserializes a canonical LE ReorgAdminResponse payload.
func DecodeReorgAdminResponse(b []byte) (*ReorgAdminResponse, error) {
	d, err := newDecBuf(b)
	if err != nil {
		return nil, err
	}
	r := &ReorgAdminResponse{}
	if r.OK, err = d.readBool(); err != nil {
		return nil, err
	}
	if r.Message, err = d.readString(); err != nil {
		return nil, err
	}
	if r.Data, err = d.readBytes(); err != nil {
		return nil, err
	}
	if err := d.checkDone(); err != nil {
		return nil, err
	}
	return r, nil
}

// EncodeOpenPCBRequest serializes an OpenPCBRequest.
func EncodeOpenPCBRequest(r *OpenPCBRequest) ([]byte, error) {
	e := newEncBuf(32 + len(r.ViewName))
	if err := e.writeString(r.ViewName); err != nil {
		return nil, err
	}
	e.writeU32(r.Flags)
	return e.bytes()
}

// DecodeOpenPCBRequest deserializes an OpenPCBRequest.
func DecodeOpenPCBRequest(b []byte) (*OpenPCBRequest, error) {
	d, err := newDecBuf(b)
	if err != nil {
		return nil, err
	}
	r := &OpenPCBRequest{}
	if r.ViewName, err = d.readString(); err != nil {
		return nil, err
	}
	if r.Flags, err = d.readU32(); err != nil {
		return nil, err
	}
	if err := d.checkDone(); err != nil {
		return nil, err
	}
	return r, nil
}

// EncodeOpenPCBResponse serializes an OpenPCBResponse.
func EncodeOpenPCBResponse(r *OpenPCBResponse) ([]byte, error) {
	e := newEncBuf(48 + len(r.ViewName) + len(r.Message))
	if err := e.writeString(string(r.Status)); err != nil {
		return nil, err
	}
	e.writeU64(r.PCBID)
	if err := e.writeString(r.ViewName); err != nil {
		return nil, err
	}
	if err := e.writeString(r.Message); err != nil {
		return nil, err
	}
	return e.bytes()
}

// DecodeOpenPCBResponse deserializes an OpenPCBResponse.
func DecodeOpenPCBResponse(b []byte) (*OpenPCBResponse, error) {
	d, err := newDecBuf(b)
	if err != nil {
		return nil, err
	}
	r := &OpenPCBResponse{}
	s, err := d.readString()
	if err != nil {
		return nil, err
	}
	r.Status = dli.StatusCode(s)
	if r.PCBID, err = d.readU64(); err != nil {
		return nil, err
	}
	if r.ViewName, err = d.readString(); err != nil {
		return nil, err
	}
	if r.Message, err = d.readString(); err != nil {
		return nil, err
	}
	if err := d.checkDone(); err != nil {
		return nil, err
	}
	return r, nil
}

// EncodeClosePCBRequest serializes a ClosePCBRequest.
func EncodeClosePCBRequest(r *ClosePCBRequest) ([]byte, error) {
	e := newEncBuf(16)
	e.writeU64(r.PCBID)
	e.writeBool(r.Commit)
	return e.bytes()
}

// DecodeClosePCBRequest deserializes a ClosePCBRequest.
func DecodeClosePCBRequest(b []byte) (*ClosePCBRequest, error) {
	d, err := newDecBuf(b)
	if err != nil {
		return nil, err
	}
	r := &ClosePCBRequest{}
	if r.PCBID, err = d.readU64(); err != nil {
		return nil, err
	}
	if r.Commit, err = d.readBool(); err != nil {
		return nil, err
	}
	if err := d.checkDone(); err != nil {
		return nil, err
	}
	return r, nil
}

// EncodeClosePCBResponse serializes a ClosePCBResponse.
func EncodeClosePCBResponse(r *ClosePCBResponse) ([]byte, error) {
	e := newEncBuf(24 + len(r.Message))
	if err := e.writeString(string(r.Status)); err != nil {
		return nil, err
	}
	if err := e.writeString(r.Message); err != nil {
		return nil, err
	}
	return e.bytes()
}

// DecodeClosePCBResponse deserializes a ClosePCBResponse.
func DecodeClosePCBResponse(b []byte) (*ClosePCBResponse, error) {
	d, err := newDecBuf(b)
	if err != nil {
		return nil, err
	}
	r := &ClosePCBResponse{}
	s, err := d.readString()
	if err != nil {
		return nil, err
	}
	r.Status = dli.StatusCode(s)
	if r.Message, err = d.readString(); err != nil {
		return nil, err
	}
	if err := d.checkDone(); err != nil {
		return nil, err
	}
	return r, nil
}

// EncodeHARedirect serializes an HARedirect notification.
func EncodeHARedirect(r *HARedirect) ([]byte, error) {
	e := newEncBuf(32 + len(r.LeaderAddr) + len(r.Reason))
	if err := e.writeString(r.LeaderAddr); err != nil {
		return nil, err
	}
	e.writeU64(r.Epoch)
	if err := e.writeString(r.Reason); err != nil {
		return nil, err
	}
	return e.bytes()
}

// DecodeHARedirect deserializes an HARedirect notification.
func DecodeHARedirect(b []byte) (*HARedirect, error) {
	d, err := newDecBuf(b)
	if err != nil {
		return nil, err
	}
	r := &HARedirect{}
	if r.LeaderAddr, err = d.readString(); err != nil {
		return nil, err
	}
	if r.Epoch, err = d.readU64(); err != nil {
		return nil, err
	}
	if r.Reason, err = d.readString(); err != nil {
		return nil, err
	}
	if err := d.checkDone(); err != nil {
		return nil, err
	}
	return r, nil
}

// EncodeErrorPayload serializes an ErrorPayload frame body.
func EncodeErrorPayload(r *ErrorPayload) ([]byte, error) {
	e := newEncBuf(32 + len(r.Message))
	if err := e.writeString(string(r.Status)); err != nil {
		return nil, err
	}
	e.writeU32(r.Code)
	if err := e.writeString(r.Message); err != nil {
		return nil, err
	}
	return e.bytes()
}

// DecodeErrorPayload deserializes an ErrorPayload frame body.
func DecodeErrorPayload(b []byte) (*ErrorPayload, error) {
	d, err := newDecBuf(b)
	if err != nil {
		return nil, err
	}
	r := &ErrorPayload{}
	s, err := d.readString()
	if err != nil {
		return nil, err
	}
	r.Status = dli.StatusCode(s)
	if r.Code, err = d.readU32(); err != nil {
		return nil, err
	}
	if r.Message, err = d.readString(); err != nil {
		return nil, err
	}
	if err := d.checkDone(); err != nil {
		return nil, err
	}
	return r, nil
}

// EncodeCallRequest serializes a dli.CallRequest into canonical LE binary form.
func EncodeCallRequest(req *dli.CallRequest) ([]byte, error) {
	if req == nil {
		return nil, fmt.Errorf("wire: nil CallRequest")
	}
	e := newEncBuf(128 + len(req.Raw) + len(req.LOData))
	vb, err := verbToByte(req.Verb)
	if err != nil {
		return nil, err
	}
	e.writeU8(vb)
	if err := e.writeString(req.ViewName); err != nil {
		return nil, err
	}
	e.writeU64(req.TxID)
	e.writeU32(uint32(len(req.SSAs)))
	for _, ssa := range req.SSAs {
		if err := e.writeSSA(ssa); err != nil {
			return nil, err
		}
	}
	if err := e.writeString(req.Segment); err != nil {
		return nil, err
	}
	if err := e.writeFieldMap(req.Fields); err != nil {
		return nil, err
	}
	if err := e.writeBytes(req.Raw); err != nil {
		return nil, err
	}
	e.writeU32(uint32(len(req.PathData)))
	for _, seg := range req.PathData {
		if err := e.writeSegmentData(seg); err != nil {
			return nil, err
		}
	}
	e.writeOptLOHandle(req.LOHandle)
	e.writeI64(req.LOOffset)
	if req.LOLength < 0 || uint64(req.LOLength) > uint64(MaxFramePayload) {
		return nil, fmt.Errorf("wire: invalid LOLength %d", req.LOLength)
	}
	e.writeU32(uint32(req.LOLength))
	if err := e.writeBytes(req.LOData); err != nil {
		return nil, err
	}
	if err := e.writeString(req.LOSpace); err != nil {
		return nil, err
	}
	e.writeU16(req.LOFlags)
	if err := e.writeString(req.FollowLink); err != nil {
		return nil, err
	}
	return e.bytes()
}

// DecodeCallRequest deserializes a canonical LE binary payload into a dli.CallRequest.
func DecodeCallRequest(b []byte) (*dli.CallRequest, error) {
	d, err := newDecBuf(b)
	if err != nil {
		return nil, err
	}
	req := &dli.CallRequest{}
	vb, err := d.readU8()
	if err != nil {
		return nil, err
	}
	if req.Verb, err = byteToVerb(vb); err != nil {
		return nil, err
	}
	if req.ViewName, err = d.readString(); err != nil {
		return nil, err
	}
	if req.TxID, err = d.readU64(); err != nil {
		return nil, err
	}
	nSSA, err := d.readU32()
	if err != nil {
		return nil, err
	}
	if uint64(nSSA)*11 > uint64(d.rem()) {
		return nil, ErrTruncated
	}
	if nSSA > 0 {
		req.SSAs = make([]dli.SSA, int(nSSA))
		for i := range req.SSAs {
			if req.SSAs[i], err = d.readSSA(); err != nil {
				return nil, err
			}
		}
	}
	if req.Segment, err = d.readString(); err != nil {
		return nil, err
	}
	if req.Fields, err = d.readFieldMap(); err != nil {
		return nil, err
	}
	if req.Raw, err = d.readBytes(); err != nil {
		return nil, err
	}
	nPath, err := d.readU32()
	if err != nil {
		return nil, err
	}
	if uint64(nPath)*uint64(14+dli.RIDSize) > uint64(d.rem()) {
		return nil, ErrTruncated
	}
	if nPath > 0 {
		req.PathData = make([]dli.SegmentData, int(nPath))
		for i := range req.PathData {
			if req.PathData[i], err = d.readSegmentData(); err != nil {
				return nil, err
			}
		}
	}
	if req.LOHandle, err = d.readOptLOHandle(); err != nil {
		return nil, err
	}
	if req.LOOffset, err = d.readI64(); err != nil {
		return nil, err
	}
	loLen, err := d.readU32()
	if err != nil {
		return nil, err
	}
	if loLen > MaxFramePayload {
		return nil, ErrFrameTooLarge
	}
	req.LOLength = int(loLen)
	if req.LOData, err = d.readBytes(); err != nil {
		return nil, err
	}
	if req.LOSpace, err = d.readString(); err != nil {
		return nil, err
	}
	if req.LOFlags, err = d.readU16(); err != nil {
		return nil, err
	}
	if req.FollowLink, err = d.readString(); err != nil {
		return nil, err
	}
	if err := d.checkDone(); err != nil {
		return nil, err
	}
	return req, nil
}

// EncodeCallResponse serializes a dli.CallResponse (single Segment, *D multi-segment
// Path, LO payload, and ExecTrace) into canonical LE binary form.
func EncodeCallResponse(resp *dli.CallResponse) ([]byte, error) {
	if resp == nil {
		return nil, fmt.Errorf("wire: nil CallResponse")
	}
	e := newEncBuf(128 + len(resp.LOData))
	if err := e.writeString(string(resp.Status)); err != nil {
		return nil, err
	}
	if err := e.writeString(resp.Message); err != nil {
		return nil, err
	}
	e.writeU64(resp.TxID)
	if resp.Segment == nil {
		e.writeBool(false)
	} else {
		e.writeBool(true)
		if err := e.writeSegmentData(*resp.Segment); err != nil {
			return nil, err
		}
	}
	e.writeU32(uint32(len(resp.Path)))
	for _, seg := range resp.Path {
		if err := e.writeSegmentData(seg); err != nil {
			return nil, err
		}
	}
	e.writeOptLOHandle(resp.LOHandle)
	if err := e.writeBytes(resp.LOData); err != nil {
		return nil, err
	}
	if err := e.writeExecTrace(resp.Trace); err != nil {
		return nil, err
	}
	return e.bytes()
}

// DecodeCallResponse deserializes a canonical LE binary payload into a dli.CallResponse.
func DecodeCallResponse(b []byte) (*dli.CallResponse, error) {
	d, err := newDecBuf(b)
	if err != nil {
		return nil, err
	}
	resp := &dli.CallResponse{}
	s, err := d.readString()
	if err != nil {
		return nil, err
	}
	resp.Status = dli.StatusCode(s)
	if resp.Message, err = d.readString(); err != nil {
		return nil, err
	}
	if resp.TxID, err = d.readU64(); err != nil {
		return nil, err
	}
	hasSeg, err := d.readBool()
	if err != nil {
		return nil, err
	}
	if hasSeg {
		seg, err := d.readSegmentData()
		if err != nil {
			return nil, err
		}
		resp.Segment = &seg
	}
	nPath, err := d.readU32()
	if err != nil {
		return nil, err
	}
	if uint64(nPath)*uint64(14+dli.RIDSize) > uint64(d.rem()) {
		return nil, ErrTruncated
	}
	if nPath > 0 {
		resp.Path = make([]dli.SegmentData, int(nPath))
		for i := range resp.Path {
			if resp.Path[i], err = d.readSegmentData(); err != nil {
				return nil, err
			}
		}
	}
	if resp.LOHandle, err = d.readOptLOHandle(); err != nil {
		return nil, err
	}
	if resp.LOData, err = d.readBytes(); err != nil {
		return nil, err
	}
	if resp.Trace, err = d.readExecTrace(); err != nil {
		return nil, err
	}
	if err := d.checkDone(); err != nil {
		return nil, err
	}
	return resp, nil
}

// EncodeAnalyzeRequest serializes a dli.AnalyzeRequest into canonical LE binary form.
func EncodeAnalyzeRequest(req *dli.AnalyzeRequest) ([]byte, error) {
	if req == nil {
		return nil, fmt.Errorf("wire: nil AnalyzeRequest")
	}
	e := newEncBuf(128 + len(req.QueryVecI8))
	opByte, err := analyzeOpToByte(req.Op)
	if err != nil {
		return nil, err
	}
	e.writeU8(opByte)
	if err := e.writeString(req.ViewName); err != nil {
		return nil, err
	}
	if err := e.writeString(req.Segment); err != nil {
		return nil, err
	}
	if err := e.writeString(req.Field); err != nil {
		return nil, err
	}
	if err := e.writeString(req.FieldB); err != nil {
		return nil, err
	}
	if err := e.writeString(req.GroupByField); err != nil {
		return nil, err
	}
	if uint64(len(req.QueryVecI8)) > uint64(MaxFramePayload) {
		return nil, ErrFrameTooLarge
	}
	e.writeU32(uint32(len(req.QueryVecI8)))
	for _, v := range req.QueryVecI8 {
		e.writeU8(uint8(v))
	}
	if req.TopK < 0 || uint64(req.TopK) > uint64(MaxFramePayload) {
		return nil, fmt.Errorf("wire: invalid TopK %d", req.TopK)
	}
	e.writeU32(uint32(req.TopK))
	if err := e.writeQualExpr(req.Filter, 0); err != nil {
		return nil, err
	}
	e.writeBool(req.VerifyParity)
	e.writeU64(req.TxID)
	return e.bytes()
}

// DecodeAnalyzeRequest deserializes a canonical LE binary payload into a dli.AnalyzeRequest.
func DecodeAnalyzeRequest(b []byte) (*dli.AnalyzeRequest, error) {
	d, err := newDecBuf(b)
	if err != nil {
		return nil, err
	}
	req := &dli.AnalyzeRequest{}
	opByte, err := d.readU8()
	if err != nil {
		return nil, err
	}
	if req.Op, err = byteToAnalyzeOp(opByte); err != nil {
		return nil, err
	}
	if req.ViewName, err = d.readString(); err != nil {
		return nil, err
	}
	if req.Segment, err = d.readString(); err != nil {
		return nil, err
	}
	if req.Field, err = d.readString(); err != nil {
		return nil, err
	}
	if req.FieldB, err = d.readString(); err != nil {
		return nil, err
	}
	if req.GroupByField, err = d.readString(); err != nil {
		return nil, err
	}
	nVec, err := d.readU32()
	if err != nil {
		return nil, err
	}
	if uint64(nVec) > uint64(d.rem()) {
		return nil, ErrTruncated
	}
	if nVec > 0 {
		req.QueryVecI8 = make([]int8, int(nVec))
		for i := range req.QueryVecI8 {
			req.QueryVecI8[i] = int8(d.b[d.pos+i])
		}
		d.pos += int(nVec)
	}
	topK, err := d.readU32()
	if err != nil {
		return nil, err
	}
	req.TopK = int(topK)
	if req.Filter, err = d.readQualExpr(0); err != nil {
		return nil, err
	}
	if req.VerifyParity, err = d.readBool(); err != nil {
		return nil, err
	}
	if req.TxID, err = d.readU64(); err != nil {
		return nil, err
	}
	if err := d.checkDone(); err != nil {
		return nil, err
	}
	return req, nil
}

// EncodeAnalyzeResponse serializes a dli.AnalyzeResponse into canonical LE binary form.
func EncodeAnalyzeResponse(resp *dli.AnalyzeResponse) ([]byte, error) {
	if resp == nil {
		return nil, fmt.Errorf("wire: nil AnalyzeResponse")
	}
	e := newEncBuf(256)
	if err := e.writeString(string(resp.Status)); err != nil {
		return nil, err
	}
	if err := e.writeString(resp.Message); err != nil {
		return nil, err
	}
	e.writeU64(resp.Count)
	e.writeDec128(resp.SumDec128)
	e.writeF64(resp.SumF64)
	e.writeF64(resp.MinF64)
	e.writeF64(resp.MaxF64)
	e.writeF64(resp.AvgF64)
	e.writeI64(resp.SumI64)

	e.writeU32(uint32(len(resp.TopK)))
	for _, hit := range resp.TopK {
		rid := hit.RID.Marshal12()
		e.b = append(e.b, rid[:]...)
		if err := e.writeString(hit.Key); err != nil {
			return nil, err
		}
		e.writeI64(hit.Score)
		e.writeF64(hit.ScoreF64)
		if err := e.writeFieldMap(hit.Fields); err != nil {
			return nil, err
		}
	}

	if len(resp.Groups) == 0 {
		e.writeU32(0)
	} else {
		keys := make([]string, 0, len(resp.Groups))
		for k := range resp.Groups {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		e.writeU32(uint32(len(keys)))
		for _, k := range keys {
			g := resp.Groups[k]
			if err := e.writeString(k); err != nil {
				return nil, err
			}
			if err := e.writeString(g.Key); err != nil {
				return nil, err
			}
			e.writeU64(g.Count)
			e.writeDec128(g.SumDec128)
			e.writeF64(g.SumF64)
			e.writeF64(g.MinF64)
			e.writeF64(g.MaxF64)
			e.writeF64(g.AvgF64)
			e.writeI64(g.SumI64)
		}
	}

	if err := e.writeString(resp.Backend); err != nil {
		return nil, err
	}
	e.writeBool(resp.ParityVerified)
	if err := e.writeString(resp.ParitySHA256); err != nil {
		return nil, err
	}
	e.writeU64(resp.LatencyNS)
	e.writeU32(resp.PagesScanned)
	return e.bytes()
}

// DecodeAnalyzeResponse deserializes a canonical LE binary payload into a dli.AnalyzeResponse.
func DecodeAnalyzeResponse(b []byte) (*dli.AnalyzeResponse, error) {
	d, err := newDecBuf(b)
	if err != nil {
		return nil, err
	}
	resp := &dli.AnalyzeResponse{}
	s, err := d.readString()
	if err != nil {
		return nil, err
	}
	resp.Status = dli.StatusCode(s)
	if resp.Message, err = d.readString(); err != nil {
		return nil, err
	}
	if resp.Count, err = d.readU64(); err != nil {
		return nil, err
	}
	if resp.SumDec128, err = d.readDec128(); err != nil {
		return nil, err
	}
	if resp.SumF64, err = d.readF64(); err != nil {
		return nil, err
	}
	if resp.MinF64, err = d.readF64(); err != nil {
		return nil, err
	}
	if resp.MaxF64, err = d.readF64(); err != nil {
		return nil, err
	}
	if resp.AvgF64, err = d.readF64(); err != nil {
		return nil, err
	}
	if resp.SumI64, err = d.readI64(); err != nil {
		return nil, err
	}

	nTop, err := d.readU32()
	if err != nil {
		return nil, err
	}
	if uint64(nTop)*uint64(24+dli.RIDSize) > uint64(d.rem()) {
		return nil, ErrTruncated
	}
	if nTop > 0 {
		resp.TopK = make([]dli.TopKHit, int(nTop))
		for i := range resp.TopK {
			if d.rem() < dli.RIDSize {
				return nil, ErrTruncated
			}
			rid, err := dli.UnmarshalRID12(d.b[d.pos : d.pos+dli.RIDSize])
			if err != nil {
				return nil, err
			}
			d.pos += dli.RIDSize
			key, err := d.readString()
			if err != nil {
				return nil, err
			}
			score, err := d.readI64()
			if err != nil {
				return nil, err
			}
			scoreF64, err := d.readF64()
			if err != nil {
				return nil, err
			}
			fields, err := d.readFieldMap()
			if err != nil {
				return nil, err
			}
			resp.TopK[i] = dli.TopKHit{
				RID:      rid,
				Key:      key,
				Score:    score,
				ScoreF64: scoreF64,
				Fields:   fields,
			}
		}
	}

	nGrp, err := d.readU32()
	if err != nil {
		return nil, err
	}
	if uint64(nGrp)*72 > uint64(d.rem()) {
		return nil, ErrTruncated
	}
	if nGrp > 0 {
		resp.Groups = make(map[string]dli.GroupAgg, int(nGrp))
		for i := uint32(0); i < nGrp; i++ {
			mapKey, err := d.readString()
			if err != nil {
				return nil, err
			}
			var g dli.GroupAgg
			if g.Key, err = d.readString(); err != nil {
				return nil, err
			}
			if g.Count, err = d.readU64(); err != nil {
				return nil, err
			}
			if g.SumDec128, err = d.readDec128(); err != nil {
				return nil, err
			}
			if g.SumF64, err = d.readF64(); err != nil {
				return nil, err
			}
			if g.MinF64, err = d.readF64(); err != nil {
				return nil, err
			}
			if g.MaxF64, err = d.readF64(); err != nil {
				return nil, err
			}
			if g.AvgF64, err = d.readF64(); err != nil {
				return nil, err
			}
			if g.SumI64, err = d.readI64(); err != nil {
				return nil, err
			}
			resp.Groups[mapKey] = g
		}
	}

	if resp.Backend, err = d.readString(); err != nil {
		return nil, err
	}
	if resp.ParityVerified, err = d.readBool(); err != nil {
		return nil, err
	}
	if resp.ParitySHA256, err = d.readString(); err != nil {
		return nil, err
	}
	if resp.LatencyNS, err = d.readU64(); err != nil {
		return nil, err
	}
	if resp.PagesScanned, err = d.readU32(); err != nil {
		return nil, err
	}
	if err := d.checkDone(); err != nil {
		return nil, err
	}
	return resp, nil
}

// --- Smart Large Object (LO*) compact chunk frame codecs ---

// EncodeLOOpenRequest serializes an LOOpenRequest.
func EncodeLOOpenRequest(r *LOOpenRequest) ([]byte, error) {
	e := newEncBuf(64 + len(r.InitialData))
	e.writeU64(r.TxID)
	if err := e.writeString(r.Space); err != nil {
		return nil, err
	}
	e.writeU16(r.Flags)
	e.writeOptLOHandle(r.Handle)
	if err := e.writeBytes(r.InitialData); err != nil {
		return nil, err
	}
	return e.bytes()
}

// DecodeLOOpenRequest deserializes an LOOpenRequest.
func DecodeLOOpenRequest(b []byte) (*LOOpenRequest, error) {
	d, err := newDecBuf(b)
	if err != nil {
		return nil, err
	}
	r := &LOOpenRequest{}
	if r.TxID, err = d.readU64(); err != nil {
		return nil, err
	}
	if r.Space, err = d.readString(); err != nil {
		return nil, err
	}
	if r.Flags, err = d.readU16(); err != nil {
		return nil, err
	}
	if r.Handle, err = d.readOptLOHandle(); err != nil {
		return nil, err
	}
	if r.InitialData, err = d.readBytes(); err != nil {
		return nil, err
	}
	if err := d.checkDone(); err != nil {
		return nil, err
	}
	return r, nil
}

// EncodeLOReadRequest serializes an LOReadRequest.
func EncodeLOReadRequest(r *LOReadRequest) ([]byte, error) {
	e := newEncBuf(48)
	e.writeU64(r.TxID)
	raw := r.Handle.Marshal24()
	e.b = append(e.b, raw[:]...)
	e.writeI64(r.Offset)
	if r.Length > MaxFramePayload {
		return nil, ErrFrameTooLarge
	}
	e.writeU32(r.Length)
	return e.bytes()
}

// DecodeLOReadRequest deserializes an LOReadRequest.
func DecodeLOReadRequest(b []byte) (*LOReadRequest, error) {
	d, err := newDecBuf(b)
	if err != nil {
		return nil, err
	}
	r := &LOReadRequest{}
	if r.TxID, err = d.readU64(); err != nil {
		return nil, err
	}
	if d.rem() < dli.LOHandleSize {
		return nil, ErrTruncated
	}
	if r.Handle, err = dli.UnmarshalLOHandle24(d.b[d.pos : d.pos+dli.LOHandleSize]); err != nil {
		return nil, err
	}
	d.pos += dli.LOHandleSize
	if r.Offset, err = d.readI64(); err != nil {
		return nil, err
	}
	if r.Length, err = d.readU32(); err != nil {
		return nil, err
	}
	if r.Length > MaxFramePayload {
		return nil, ErrFrameTooLarge
	}
	if err := d.checkDone(); err != nil {
		return nil, err
	}
	return r, nil
}

// EncodeLOWriteRequest serializes an LOWriteRequest.
func EncodeLOWriteRequest(r *LOWriteRequest) ([]byte, error) {
	e := newEncBuf(48 + len(r.Data))
	e.writeU64(r.TxID)
	raw := r.Handle.Marshal24()
	e.b = append(e.b, raw[:]...)
	e.writeI64(r.Offset)
	if err := e.writeBytes(r.Data); err != nil {
		return nil, err
	}
	return e.bytes()
}

// DecodeLOWriteRequest deserializes an LOWriteRequest.
func DecodeLOWriteRequest(b []byte) (*LOWriteRequest, error) {
	d, err := newDecBuf(b)
	if err != nil {
		return nil, err
	}
	r := &LOWriteRequest{}
	if r.TxID, err = d.readU64(); err != nil {
		return nil, err
	}
	if d.rem() < dli.LOHandleSize {
		return nil, ErrTruncated
	}
	if r.Handle, err = dli.UnmarshalLOHandle24(d.b[d.pos : d.pos+dli.LOHandleSize]); err != nil {
		return nil, err
	}
	d.pos += dli.LOHandleSize
	if r.Offset, err = d.readI64(); err != nil {
		return nil, err
	}
	if r.Data, err = d.readBytes(); err != nil {
		return nil, err
	}
	if err := d.checkDone(); err != nil {
		return nil, err
	}
	return r, nil
}

// EncodeLOStatRequest serializes an LOStatRequest.
func EncodeLOStatRequest(r *LOStatRequest) ([]byte, error) {
	e := newEncBuf(32)
	e.writeU64(r.TxID)
	raw := r.Handle.Marshal24()
	e.b = append(e.b, raw[:]...)
	return e.bytes()
}

// DecodeLOStatRequest deserializes an LOStatRequest.
func DecodeLOStatRequest(b []byte) (*LOStatRequest, error) {
	d, err := newDecBuf(b)
	if err != nil {
		return nil, err
	}
	r := &LOStatRequest{}
	if r.TxID, err = d.readU64(); err != nil {
		return nil, err
	}
	if d.rem() < dli.LOHandleSize {
		return nil, ErrTruncated
	}
	if r.Handle, err = dli.UnmarshalLOHandle24(d.b[d.pos : d.pos+dli.LOHandleSize]); err != nil {
		return nil, err
	}
	d.pos += dli.LOHandleSize
	if err := d.checkDone(); err != nil {
		return nil, err
	}
	return r, nil
}

// EncodeLOResponse serializes an LOResponse.
func EncodeLOResponse(r *LOResponse) ([]byte, error) {
	e := newEncBuf(64 + len(r.Data))
	if err := e.writeString(string(r.Status)); err != nil {
		return nil, err
	}
	if err := e.writeString(r.Message); err != nil {
		return nil, err
	}
	e.writeU64(r.TxID)
	raw := r.Handle.Marshal24()
	e.b = append(e.b, raw[:]...)
	if err := e.writeBytes(r.Data); err != nil {
		return nil, err
	}
	e.writeU64(r.Size)
	e.writeBool(r.EOF)
	return e.bytes()
}

// DecodeLOResponse deserializes an LOResponse.
func DecodeLOResponse(b []byte) (*LOResponse, error) {
	d, err := newDecBuf(b)
	if err != nil {
		return nil, err
	}
	r := &LOResponse{}
	s, err := d.readString()
	if err != nil {
		return nil, err
	}
	r.Status = dli.StatusCode(s)
	if r.Message, err = d.readString(); err != nil {
		return nil, err
	}
	if r.TxID, err = d.readU64(); err != nil {
		return nil, err
	}
	if d.rem() < dli.LOHandleSize {
		return nil, ErrTruncated
	}
	if r.Handle, err = dli.UnmarshalLOHandle24(d.b[d.pos : d.pos+dli.LOHandleSize]); err != nil {
		return nil, err
	}
	d.pos += dli.LOHandleSize
	if r.Data, err = d.readBytes(); err != nil {
		return nil, err
	}
	if r.Size, err = d.readU64(); err != nil {
		return nil, err
	}
	if r.EOF, err = d.readBool(); err != nil {
		return nil, err
	}
	if err := d.checkDone(); err != nil {
		return nil, err
	}
	return r, nil
}

// EncodeOpenExtStreamRequest serializes an OpenExtStreamRequest in canonical LE bytes.
func EncodeOpenExtStreamRequest(r *OpenExtStreamRequest) ([]byte, error) {
	if r == nil {
		return nil, fmt.Errorf("wire: nil OpenExtStreamRequest")
	}
	e := newEncBuf(64 + len(r.Protocol) + len(r.ViewName))
	if err := e.writeString(r.Protocol); err != nil {
		return nil, err
	}
	if err := e.writeString(r.ViewName); err != nil {
		return nil, err
	}
	e.writeU32(r.Flags)
	if err := e.writeStringMap(r.Metadata); err != nil {
		return nil, err
	}
	return e.bytes()
}

// DecodeOpenExtStreamRequest deserializes an OpenExtStreamRequest.
func DecodeOpenExtStreamRequest(b []byte) (*OpenExtStreamRequest, error) {
	d, err := newDecBuf(b)
	if err != nil {
		return nil, err
	}
	r := &OpenExtStreamRequest{}
	if r.Protocol, err = d.readString(); err != nil {
		return nil, err
	}
	if r.ViewName, err = d.readString(); err != nil {
		return nil, err
	}
	if r.Flags, err = d.readU32(); err != nil {
		return nil, err
	}
	if r.Metadata, err = d.readStringMap(); err != nil {
		return nil, err
	}
	if err := d.checkDone(); err != nil {
		return nil, err
	}
	return r, nil
}

// EncodeOpenExtStreamResponse serializes an OpenExtStreamResponse in canonical LE bytes.
func EncodeOpenExtStreamResponse(r *OpenExtStreamResponse) ([]byte, error) {
	if r == nil {
		return nil, fmt.Errorf("wire: nil OpenExtStreamResponse")
	}
	e := newEncBuf(64 + len(r.Protocol) + len(r.Message))
	if err := e.writeString(string(r.Status)); err != nil {
		return nil, err
	}
	e.writeU64(r.StreamID)
	if err := e.writeString(r.Protocol); err != nil {
		return nil, err
	}
	if err := e.writeString(r.Message); err != nil {
		return nil, err
	}
	if err := e.writeStringMap(r.Metadata); err != nil {
		return nil, err
	}
	return e.bytes()
}

// DecodeOpenExtStreamResponse deserializes an OpenExtStreamResponse.
func DecodeOpenExtStreamResponse(b []byte) (*OpenExtStreamResponse, error) {
	d, err := newDecBuf(b)
	if err != nil {
		return nil, err
	}
	r := &OpenExtStreamResponse{}
	s, err := d.readString()
	if err != nil {
		return nil, err
	}
	r.Status = dli.StatusCode(s)
	if r.StreamID, err = d.readU64(); err != nil {
		return nil, err
	}
	if r.Protocol, err = d.readString(); err != nil {
		return nil, err
	}
	if r.Message, err = d.readString(); err != nil {
		return nil, err
	}
	if r.Metadata, err = d.readStringMap(); err != nil {
		return nil, err
	}
	if err := d.checkDone(); err != nil {
		return nil, err
	}
	return r, nil
}

// EncodeExtFramePayload serializes an ExtFramePayload in canonical LE bytes.
func EncodeExtFramePayload(r *ExtFramePayload) ([]byte, error) {
	if r == nil {
		return nil, fmt.Errorf("wire: nil ExtFramePayload")
	}
	e := newEncBuf(8 + len(r.Data))
	e.writeU16(r.Kind)
	e.writeU16(r.Flags)
	if err := e.writeBytes(r.Data); err != nil {
		return nil, err
	}
	return e.bytes()
}

// DecodeExtFramePayload deserializes an ExtFramePayload.
func DecodeExtFramePayload(b []byte) (*ExtFramePayload, error) {
	d, err := newDecBuf(b)
	if err != nil {
		return nil, err
	}
	r := &ExtFramePayload{}
	if r.Kind, err = d.readU16(); err != nil {
		return nil, err
	}
	if r.Flags, err = d.readU16(); err != nil {
		return nil, err
	}
	if r.Data, err = d.readBytes(); err != nil {
		return nil, err
	}
	if err := d.checkDone(); err != nil {
		return nil, err
	}
	return r, nil
}
