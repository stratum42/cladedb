// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build goexperiment.billetruntime

package wire

import "billet/mathcr"

func canonNaNBits(u uint64) uint64 {
	return mathcr.CanonNaNBits(u)
}
