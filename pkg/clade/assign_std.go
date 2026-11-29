// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build !goexperiment.billetruntime

package clade

import (
	"errors"
	"reflect"
	"strings"
	"sync"
)

var (
	errAssignNilPointer = errors.New("cladedb: AssignRecord nil struct pointer")
	errAssignNotStruct  = errors.New("cladedb: AssignRecord destination and source must be pointers to structs")
)

type assignPair struct {
	dst reflect.Type
	src reflect.Type
}

type assignOp struct {
	dstIndex []int
	srcIndex []int
}

type assignPlan struct {
	ops []assignOp
}

var assignPlanCache sync.Map // map[assignPair]*assignPlan

// AssignRecord projects matching fields from src into dst using structured BY NAME
// structural assignment. Under standard upstream Go (!goexperiment.billetruntime),
// it uses a lock-free cached reflection plan matching Billet's
// billet/record.AssignByName semantics (including recursive nested structs,
// promoted anonymous embedded structs, and `billet:"name"` / `billet:"-"` tags).
func AssignRecord[D, S any](dst *D, src *S) int {
	if dst == nil || src == nil {
		panic(errAssignNilPointer)
	}
	dv := reflect.ValueOf(dst).Elem()
	sv := reflect.ValueOf(src).Elem()
	dt := dv.Type()
	st := sv.Type()
	if dt.Kind() != reflect.Struct || st.Kind() != reflect.Struct {
		panic(errAssignNotStruct)
	}

	plan := getOrBuildAssignPlan(dt, st)
	for _, op := range plan.ops {
		dv.FieldByIndex(op.dstIndex).Set(sv.FieldByIndex(op.srcIndex))
	}
	return len(plan.ops)
}

func getOrBuildAssignPlan(dt, st reflect.Type) *assignPlan {
	key := assignPair{dst: dt, src: st}
	if cached, ok := assignPlanCache.Load(key); ok {
		return cached.(*assignPlan)
	}
	p := &assignPlan{}
	buildAssignOps(p, dt, st, nil, nil)
	actual, _ := assignPlanCache.LoadOrStore(key, p)
	return actual.(*assignPlan)
}

type assignFieldEntry struct {
	name  string
	typ   reflect.Type
	index []int
	depth int
}

func collectAssignFields(t reflect.Type) ([]assignFieldEntry, map[string]assignFieldEntry) {
	type queueItem struct {
		typ   reflect.Type
		index []int
		depth int
	}
	queue := []queueItem{{typ: t, depth: 0}}
	byName := make(map[string]assignFieldEntry)
	ambiguous := make(map[string]int)
	var ordered []assignFieldEntry

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for i := 0; i < cur.typ.NumField(); i++ {
			sf := cur.typ.Field(i)
			tag := sf.Tag.Get("billet")
			if tag == "-" {
				continue
			}
			idx := make([]int, len(cur.index)+1)
			copy(idx, cur.index)
			idx[len(cur.index)] = i

			if sf.Anonymous && sf.Type.Kind() == reflect.Struct && tag == "" {
				queue = append(queue, queueItem{
					typ:   sf.Type,
					index: idx,
					depth: cur.depth + 1,
				})
				if !sf.IsExported() {
					continue
				}
			}
			if !sf.IsExported() {
				continue
			}
			name := sf.Name
			if tag != "" {
				if comma := strings.IndexByte(tag, ','); comma >= 0 {
					tag = tag[:comma]
				}
				if tag != "" {
					name = tag
				}
			}
			entry := assignFieldEntry{
				name:  name,
				typ:   sf.Type,
				index: idx,
				depth: cur.depth,
			}
			if prev, exists := byName[name]; exists {
				if entry.depth == prev.depth {
					ambiguous[name] = entry.depth
				}
				continue
			}
			byName[name] = entry
			ordered = append(ordered, entry)
		}
	}

	for name, ambDepth := range ambiguous {
		if entry, ok := byName[name]; ok && entry.depth == ambDepth {
			delete(byName, name)
		}
	}
	filtered := ordered[:0]
	for _, e := range ordered {
		if kept, ok := byName[e.name]; ok && slicesEqualInt(kept.index, e.index) && kept.typ == e.typ {
			filtered = append(filtered, e)
		}
	}
	return filtered, byName
}

func slicesEqualInt(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func joinIndex(prefix, suffix []int) []int {
	out := make([]int, len(prefix)+len(suffix))
	copy(out, prefix)
	copy(out[len(prefix):], suffix)
	return out
}

func buildAssignOps(p *assignPlan, dt, st reflect.Type, dstPrefix, srcPrefix []int) {
	dstList, _ := collectAssignFields(dt)
	_, srcMap := collectAssignFields(st)

	for _, df := range dstList {
		sf, ok := srcMap[df.name]
		if !ok {
			continue
		}
		dIdx := joinIndex(dstPrefix, df.index)
		sIdx := joinIndex(srcPrefix, sf.index)

		if df.typ == sf.typ {
			p.ops = append(p.ops, assignOp{dstIndex: dIdx, srcIndex: sIdx})
			continue
		}
		if df.typ.Kind() == reflect.Struct && sf.typ.Kind() == reflect.Struct {
			buildAssignOps(p, df.typ, sf.typ, dIdx, sIdx)
			continue
		}
		if sf.typ.AssignableTo(df.typ) {
			p.ops = append(p.ops, assignOp{dstIndex: dIdx, srcIndex: sIdx})
		}
	}
}
