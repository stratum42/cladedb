// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build !goexperiment.billetruntime

package wire

const (
	canonicalQNaN uint64 = 0x7ff8000000000000
	f64ExpMask    uint64 = 0x7ff0000000000000
	f64FracMask   uint64 = 0x000fffffffffffff
)

// canonNaNBits canonicalizes any IEEE 754 binary64 NaN bit pattern to
// 0x7ff8000000000000, matching Billet billet/mathcr.CanonNaNBits bit-for-bit.
func canonNaNBits(u uint64) uint64 {
	if (u&f64ExpMask) == f64ExpMask && (u&f64FracMask) != 0 {
		return canonicalQNaN
	}
	return u
}
