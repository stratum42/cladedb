// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package clade

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/stratum42/cladedb/pkg/dli"
	"github.com/stratum42/cladedb/pkg/wire"
)

// Analyze executes an Analytics VP pushdown scan or vector Top-K query scoped
// to this PCB's VIEW sensitization and active transaction snapshot.
func (p *PCB) Analyze(ctx context.Context, req *dli.AnalyzeRequest) (*dli.AnalyzeResponse, error) {
	if req == nil {
		return nil, dli.NewError(dli.StatusAD, "nil AnalyzeRequest")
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
	payload, err := wire.EncodeAnalyzeRequest(&reqCopy)
	if err != nil {
		return nil, err
	}
	var flags uint8
	if p.trace.Load() {
		flags |= wire.FlagTrace
	}
	if reqCopy.VerifyParity {
		flags |= wire.FlagParityVerify
	}
	reqID := p.reqSeq.Add(1)
	if _, err := wire.WriteFrame(p.stream, wire.NewHeader(wire.OpAnalyze, flags, reqID, 0), payload); err != nil {
		return nil, err
	}
	h, rp, err := readFrameWithContext(ctx, p.stream)
	if err != nil {
		return nil, err
	}
	if err := checkFrameError(h, rp); err != nil {
		return nil, err
	}
	return wire.DecodeAnalyzeResponse(rp)
}

// --- Zero-ORM cached typed binding helper ---

var (
	dec128Type    = reflect.TypeOf(dli.Dec128{})
	loHandleType  = reflect.TypeOf(dli.LOHandle{})
	linkPtrType   = reflect.TypeOf(dli.LinkPtr{})
	ridType       = reflect.TypeOf(dli.RID{})
	bitStringType = reflect.TypeOf(dli.BitString{})
	timeType      = reflect.TypeOf(time.Time{})
	uuidType      = reflect.TypeOf([16]byte{})
	byteSliceType = reflect.TypeOf([]byte(nil))

	bindCache sync.Map // reflect.Type -> *structBindPlan
)

type fieldBinding struct {
	index []int
	typ   reflect.Type
}

type structBindPlan struct {
	byExact map[string]fieldBinding
	byNorm  map[string]fieldBinding
}

func getStructBindPlan(t reflect.Type) (*structBindPlan, error) {
	if cached, ok := bindCache.Load(t); ok {
		return cached.(*structBindPlan), nil
	}
	if t.Kind() != reflect.Struct {
		return nil, fmt.Errorf("cladedb: BindSegment destination must be pointer to struct, got *%s", t.Kind())
	}
	plan := &structBindPlan{
		byExact: make(map[string]fieldBinding, t.NumField()),
		byNorm:  make(map[string]fieldBinding, t.NumField()),
	}
	collectFields(t, nil, plan)
	actual, _ := bindCache.LoadOrStore(t, plan)
	return actual.(*structBindPlan), nil
}

func collectFields(t reflect.Type, prefix []int, plan *structBindPlan) {
	for i := 0; i < t.NumField(); i++ {
		sf := t.Field(i)
		if !sf.IsExported() {
			continue
		}
		idx := make([]int, len(prefix)+1)
		copy(idx, prefix)
		idx[len(prefix)] = i

		if sf.Anonymous && sf.Type.Kind() == reflect.Struct &&
			sf.Type != dec128Type && sf.Type != timeType && sf.Type != bitStringType {
			collectFields(sf.Type, idx, plan)
			continue
		}

		name := ""
		for _, tagKey := range []string{"cladedb", "dli", "billet"} {
			if tv := sf.Tag.Get(tagKey); tv != "" {
				if tv == "-" {
					name = "-"
					break
				}
				if comma := strings.IndexByte(tv, ','); comma >= 0 {
					tv = tv[:comma]
				}
				if tv != "" {
					name = tv
					break
				}
			}
		}
		if name == "-" {
			continue
		}

		fb := fieldBinding{index: idx, typ: sf.Type}
		if name != "" {
			plan.byExact[name] = fb
			plan.byNorm[normalizeFieldName(name)] = fb
		}
		if _, exists := plan.byExact[sf.Name]; !exists {
			plan.byExact[sf.Name] = fb
		}
		norm := normalizeFieldName(sf.Name)
		if _, exists := plan.byNorm[norm]; !exists {
			plan.byNorm[norm] = fb
		}
	}
}

func normalizeFieldName(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '_' || c == '-' {
			continue
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}

// BindSegment binds matching fields from seg.Fields into struct *dst using a
// cached field-offset plan. Struct fields may declare `cladedb:"col"`, `dli:"col"`,
// or `billet:"col"` tags, or match by exact/case-insensitive/snake_case name.
func BindSegment[T any](dst *T, seg dli.SegmentData) error {
	if dst == nil {
		return errors.New("cladedb: BindSegment nil destination pointer")
	}
	rv := reflect.ValueOf(dst).Elem()
	plan, err := getStructBindPlan(rv.Type())
	if err != nil {
		return err
	}
	for k, v := range seg.Fields {
		fb, ok := plan.byExact[k]
		if !ok {
			fb, ok = plan.byNorm[normalizeFieldName(k)]
			if !ok {
				continue
			}
		}
		fv := rv.FieldByIndex(fb.index)
		if err := assignBoundValue(fv, v); err != nil {
			return fmt.Errorf("cladedb: bind field %q: %w", k, err)
		}
	}
	return nil
}

// BindPath finds the first segment matching segmentName in a *D path response
// and binds it into *dst via BindSegment.
func BindPath[T any](dst *T, path []dli.SegmentData, segmentName string) error {
	for i := range path {
		if path[i].Segment == segmentName {
			return BindSegment(dst, path[i])
		}
	}
	return dli.NewError(dli.StatusGE, fmt.Sprintf("segment %q not present in path", segmentName))
}

func assignBoundValue(dst reflect.Value, v any) error {
	if v == nil {
		dst.Set(reflect.Zero(dst.Type()))
		return nil
	}

	// Dereference pointer fields (e.g. *int64, *string, *decimal.Dec128).
	if dst.Kind() == reflect.Ptr {
		elem := reflect.New(dst.Type().Elem())
		if err := assignBoundValue(elem.Elem(), v); err != nil {
			return err
		}
		dst.Set(elem)
		return nil
	}

	// Exact type fast path.
	valRV := reflect.ValueOf(v)
	if valRV.Type().AssignableTo(dst.Type()) {
		dst.Set(valRV)
		return nil
	}

	// Special CladeDB / Billet types.
	switch dst.Type() {
	case dec128Type:
		switch x := v.(type) {
		case dli.Dec128:
			dst.Set(reflect.ValueOf(x))
			return nil
		case string:
			d, err := dli.ParseDec128(x)
			if err != nil {
				return err
			}
			dst.Set(reflect.ValueOf(d))
			return nil
		case int64:
			dst.Set(reflect.ValueOf(dli.Dec128FromInt64(x)))
			return nil
		case uint64:
			dst.Set(reflect.ValueOf(dli.Dec128FromUint64(x)))
			return nil
		case float64:
			dst.Set(reflect.ValueOf(dli.Dec128FromFloat64(x)))
			return nil
		}

	case timeType:
		switch x := v.(type) {
		case int64:
			dst.Set(reflect.ValueOf(time.Unix(0, x).UTC()))
			return nil
		case string:
			t, err := time.Parse(time.RFC3339Nano, x)
			if err != nil {
				return err
			}
			dst.Set(reflect.ValueOf(t.UTC()))
			return nil
		}

	case uuidType:
		switch x := v.(type) {
		case []byte:
			if len(x) == 16 {
				var u [16]byte
				copy(u[:], x)
				dst.Set(reflect.ValueOf(u))
				return nil
			}
		case string:
			u, err := parseUUIDHex(x)
			if err != nil {
				return err
			}
			dst.Set(reflect.ValueOf(u))
			return nil
		}

	case loHandleType, linkPtrType, ridType, bitStringType:
		return fmt.Errorf("cannot assign %T to %s", v, dst.Type())

	case byteSliceType:
		if s, ok := v.(string); ok {
			dst.SetBytes([]byte(s))
			return nil
		}
	}

	// Primitive conversions.
	switch dst.Kind() {
	case reflect.String:
		switch x := v.(type) {
		case []byte:
			dst.SetString(string(x))
			return nil
		case [16]byte:
			dst.SetString(formatUUIDHex(x))
			return nil
		case dli.Dec128:
			dst.SetString(x.String())
			return nil
		}
	case reflect.Bool:
		if b, ok := v.(bool); ok {
			dst.SetBool(b)
			return nil
		}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		switch x := v.(type) {
		case int64:
			dst.SetInt(x)
			return nil
		case int:
			dst.SetInt(int64(x))
			return nil
		case int32:
			dst.SetInt(int64(x))
			return nil
		case uint64:
			dst.SetInt(int64(x))
			return nil
		}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		switch x := v.(type) {
		case uint64:
			dst.SetUint(x)
			return nil
		case int64:
			if x >= 0 {
				dst.SetUint(uint64(x))
				return nil
			}
		case uint:
			dst.SetUint(uint64(x))
			return nil
		}
	case reflect.Float32, reflect.Float64:
		switch x := v.(type) {
		case float64:
			dst.SetFloat(x)
			return nil
		case float32:
			dst.SetFloat(float64(x))
			return nil
		case int64:
			dst.SetFloat(float64(x))
			return nil
		}
	}

	if valRV.Type().ConvertibleTo(dst.Type()) {
		dst.Set(valRV.Convert(dst.Type()))
		return nil
	}
	return fmt.Errorf("cannot assign %T to %s", v, dst.Type())
}

func parseUUIDHex(s string) ([16]byte, error) {
	var u [16]byte
	clean := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if len(clean) != 32 {
		return u, fmt.Errorf("invalid UUID %q", s)
	}
	raw, err := hex.DecodeString(clean)
	if err != nil || len(raw) != 16 {
		return u, fmt.Errorf("invalid UUID %q", s)
	}
	copy(u[:], raw)
	return u, nil
}

func formatUUIDHex(u [16]byte) string {
	var buf [36]byte
	hex.Encode(buf[0:8], u[0:4])
	buf[8] = '-'
	hex.Encode(buf[9:13], u[4:6])
	buf[13] = '-'
	hex.Encode(buf[14:18], u[6:8])
	buf[18] = '-'
	hex.Encode(buf[19:23], u[8:10])
	buf[23] = '-'
	hex.Encode(buf[24:36], u[10:16])
	return string(buf[:])
}
