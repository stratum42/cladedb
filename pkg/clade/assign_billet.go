// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build goexperiment.billetruntime

package clade

import "billet/record"

// AssignRecord projects matching fields from src into dst using Billet's
// structured BY NAME structural assignment (billet/record.AssignByName), eligible for
// zero-allocation -lto=thin lowering.
func AssignRecord[D, S any](dst *D, src *S) int {
	return record.AssignByName(dst, src)
}
