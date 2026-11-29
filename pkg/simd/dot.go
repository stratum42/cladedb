// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package simd provides deterministic, cross-architecture pure-Go vector
// reductions.
//
// Every reduction uses a single portable Go body with 8-lane unrolled scalar
// accumulators folded pairwise and explicit Go-spec FMA barriers on every
// multiply-accumulate step. Explicit float32(...) / float64(...) conversions
// round each product before accumulation, guaranteeing bit-identical IEEE 754
// results across amd64, arm64, ppc64, ppc64le, and s390x with zero assembly
// and zero per-architecture divergence.
package simd

// Block is the unroll width (number of independent accumulator lanes) used by
// all reductions in this package.
const Block = 8

// Dot32 returns the deterministic 8-lane pairwise dot product of a and b in
// float32 precision with explicit FMA barriers. If len(a) != len(b), the
// reduction covers the first min(len(a), len(b)) elements.
func Dot32(a, b []float32) float32 {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	if n == 0 {
		return 0
	}
	a = a[:n:n]
	b = b[:n:n]

	var s0, s1, s2, s3, s4, s5, s6, s7 float32
	i := 0
	for ; i+Block <= n; i += Block {
		x := a[i : i+Block : i+Block]
		y := b[i : i+Block : i+Block]
		_ = x[7]
		_ = y[7]
		s0 += float32(x[0] * y[0])
		s1 += float32(x[1] * y[1])
		s2 += float32(x[2] * y[2])
		s3 += float32(x[3] * y[3])
		s4 += float32(x[4] * y[4])
		s5 += float32(x[5] * y[5])
		s6 += float32(x[6] * y[6])
		s7 += float32(x[7] * y[7])
	}
	var tail float32
	for ; i < n; i++ {
		tail += float32(a[i] * b[i])
	}
	return ((s0 + s1) + (s2 + s3)) + ((s4 + s5) + (s6 + s7)) + tail
}

// SumSq32 returns the deterministic 8-lane pairwise sum of squares of a in
// float32 precision with explicit FMA barriers.
func SumSq32(a []float32) float32 {
	n := len(a)
	if n == 0 {
		return 0
	}
	a = a[:n:n]

	var s0, s1, s2, s3, s4, s5, s6, s7 float32
	i := 0
	for ; i+Block <= n; i += Block {
		x := a[i : i+Block : i+Block]
		_ = x[7]
		s0 += float32(x[0] * x[0])
		s1 += float32(x[1] * x[1])
		s2 += float32(x[2] * x[2])
		s3 += float32(x[3] * x[3])
		s4 += float32(x[4] * x[4])
		s5 += float32(x[5] * x[5])
		s6 += float32(x[6] * x[6])
		s7 += float32(x[7] * x[7])
	}
	var tail float32
	for ; i < n; i++ {
		v := a[i]
		tail += float32(v * v)
	}
	return ((s0 + s1) + (s2 + s3)) + ((s4 + s5) + (s6 + s7)) + tail
}

// L2Sq32 returns the deterministic 8-lane pairwise squared Euclidean distance
// between a and b in float32 precision with explicit FMA barriers. If
// len(a) != len(b), the reduction covers the first min(len(a), len(b)) elements.
func L2Sq32(a, b []float32) float32 {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	if n == 0 {
		return 0
	}
	a = a[:n:n]
	b = b[:n:n]

	var s0, s1, s2, s3, s4, s5, s6, s7 float32
	i := 0
	for ; i+Block <= n; i += Block {
		x := a[i : i+Block : i+Block]
		y := b[i : i+Block : i+Block]
		_ = x[7]
		_ = y[7]
		d0 := x[0] - y[0]
		d1 := x[1] - y[1]
		d2 := x[2] - y[2]
		d3 := x[3] - y[3]
		d4 := x[4] - y[4]
		d5 := x[5] - y[5]
		d6 := x[6] - y[6]
		d7 := x[7] - y[7]
		s0 += float32(d0 * d0)
		s1 += float32(d1 * d1)
		s2 += float32(d2 * d2)
		s3 += float32(d3 * d3)
		s4 += float32(d4 * d4)
		s5 += float32(d5 * d5)
		s6 += float32(d6 * d6)
		s7 += float32(d7 * d7)
	}
	var tail float32
	for ; i < n; i++ {
		d := a[i] - b[i]
		tail += float32(d * d)
	}
	return ((s0 + s1) + (s2 + s3)) + ((s4 + s5) + (s6 + s7)) + tail
}

// Dot64 returns the deterministic 8-lane pairwise dot product of float32 slices
// a and b accumulated in float64 precision with explicit FMA barriers. If
// len(a) != len(b), the reduction covers the first min(len(a), len(b)) elements.
func Dot64(a, b []float32) float64 {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	if n == 0 {
		return 0
	}
	a = a[:n:n]
	b = b[:n:n]

	var s0, s1, s2, s3, s4, s5, s6, s7 float64
	i := 0
	for ; i+Block <= n; i += Block {
		x := a[i : i+Block : i+Block]
		y := b[i : i+Block : i+Block]
		_ = x[7]
		_ = y[7]
		s0 += float64(float64(x[0]) * float64(y[0]))
		s1 += float64(float64(x[1]) * float64(y[1]))
		s2 += float64(float64(x[2]) * float64(y[2]))
		s3 += float64(float64(x[3]) * float64(y[3]))
		s4 += float64(float64(x[4]) * float64(y[4]))
		s5 += float64(float64(x[5]) * float64(y[5]))
		s6 += float64(float64(x[6]) * float64(y[6]))
		s7 += float64(float64(x[7]) * float64(y[7]))
	}
	var tail float64
	for ; i < n; i++ {
		tail += float64(float64(a[i]) * float64(b[i]))
	}
	return ((s0 + s1) + (s2 + s3)) + ((s4 + s5) + (s6 + s7)) + tail
}

// SumSq64 returns the deterministic 8-lane pairwise sum of squares of float32
// slice a accumulated in float64 precision with explicit FMA barriers.
func SumSq64(a []float32) float64 {
	n := len(a)
	if n == 0 {
		return 0
	}
	a = a[:n:n]

	var s0, s1, s2, s3, s4, s5, s6, s7 float64
	i := 0
	for ; i+Block <= n; i += Block {
		x := a[i : i+Block : i+Block]
		_ = x[7]
		s0 += float64(float64(x[0]) * float64(x[0]))
		s1 += float64(float64(x[1]) * float64(x[1]))
		s2 += float64(float64(x[2]) * float64(x[2]))
		s3 += float64(float64(x[3]) * float64(x[3]))
		s4 += float64(float64(x[4]) * float64(x[4]))
		s5 += float64(float64(x[5]) * float64(x[5]))
		s6 += float64(float64(x[6]) * float64(x[6]))
		s7 += float64(float64(x[7]) * float64(x[7]))
	}
	var tail float64
	for ; i < n; i++ {
		v := float64(a[i])
		tail += float64(v * v)
	}
	return ((s0 + s1) + (s2 + s3)) + ((s4 + s5) + (s6 + s7)) + tail
}

// SumSqF64 returns the deterministic 8-lane pairwise sum of squares of float64
// slice a with explicit FMA barriers.
func SumSqF64(a []float64) float64 {
	n := len(a)
	if n == 0 {
		return 0
	}
	a = a[:n:n]

	var s0, s1, s2, s3, s4, s5, s6, s7 float64
	i := 0
	for ; i+Block <= n; i += Block {
		x := a[i : i+Block : i+Block]
		_ = x[7]
		s0 += float64(x[0] * x[0])
		s1 += float64(x[1] * x[1])
		s2 += float64(x[2] * x[2])
		s3 += float64(x[3] * x[3])
		s4 += float64(x[4] * x[4])
		s5 += float64(x[5] * x[5])
		s6 += float64(x[6] * x[6])
		s7 += float64(x[7] * x[7])
	}
	var tail float64
	for ; i < n; i++ {
		v := a[i]
		tail += float64(v * v)
	}
	return ((s0 + s1) + (s2 + s3)) + ((s4 + s5) + (s6 + s7)) + tail
}
