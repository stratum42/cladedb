// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package simd

import (
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// makeDeterministicF32 generates a deterministic pseudo-random sequence of
// float32 values with mixed signs and varied exponents, avoiding special values.
func makeDeterministicF32(n int, seed uint64) []float32 {
	out := make([]float32, n)
	x := seed ^ 0x9E3779B97F4A7C15
	for i := 0; i < n; i++ {
		// SplitMix64 step.
		x += 0x9E3779B97F4A7C15
		z := x
		z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
		z = (z ^ (z >> 27)) * 0x94D049BB133111EB
		z = z ^ (z >> 31)
		// Map to [-2.0, 2.0) with 24-bit mantissa granularity.
		u := int32(z>>40) - (1 << 23)
		out[i] = float32(u) / float32(1<<22)
	}
	return out
}

// makeDeterministicF64 generates a deterministic pseudo-random sequence of
// float64 values with full 53-bit significand entropy.
func makeDeterministicF64(n int, seed uint64) []float64 {
	out := make([]float64, n)
	x := seed ^ 0xD1B54A32D192ED03
	for i := 0; i < n; i++ {
		x += 0x9E3779B97F4A7C15
		z := x
		z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
		z = (z ^ (z >> 27)) * 0x94D049BB133111EB
		z = z ^ (z >> 31)
		u := int64(z>>11) - (1 << 52)
		out[i] = float64(u) / float64(1<<51)
	}
	return out
}

// Reference 8-lane pairwise reductions using explicit non-fused ops via
// math.Float32frombits/Float64frombits round-trips as an independent oracle
// that cannot possibly be fused by any compiler.
func mul32NoFMA(a, b float32) float32 {
	return math.Float32frombits(math.Float32bits(a * b))
}

func add32NoFMA(a, b float32) float32 {
	return math.Float32frombits(math.Float32bits(a + b))
}

func mul64NoFMA(a, b float64) float64 {
	return math.Float64frombits(math.Float64bits(a * b))
}

func add64NoFMA(a, b float64) float64 {
	return math.Float64frombits(math.Float64bits(a + b))
}

func refDot32(a, b []float32) float32 {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	var lanes [Block]float32
	i := 0
	for ; i+Block <= n; i += Block {
		for k := 0; k < Block; k++ {
			lanes[k] = add32NoFMA(lanes[k], mul32NoFMA(a[i+k], b[i+k]))
		}
	}
	var tail float32
	for ; i < n; i++ {
		tail = add32NoFMA(tail, mul32NoFMA(a[i], b[i]))
	}
	left := add32NoFMA(add32NoFMA(lanes[0], lanes[1]), add32NoFMA(lanes[2], lanes[3]))
	right := add32NoFMA(add32NoFMA(lanes[4], lanes[5]), add32NoFMA(lanes[6], lanes[7]))
	return add32NoFMA(add32NoFMA(left, right), tail)
}

func refSumSq32(a []float32) float32 {
	return refDot32(a, a)
}

func refL2Sq32(a, b []float32) float32 {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	var lanes [Block]float32
	i := 0
	for ; i+Block <= n; i += Block {
		for k := 0; k < Block; k++ {
			d := math.Float32frombits(math.Float32bits(a[i+k] - b[i+k]))
			lanes[k] = add32NoFMA(lanes[k], mul32NoFMA(d, d))
		}
	}
	var tail float32
	for ; i < n; i++ {
		d := math.Float32frombits(math.Float32bits(a[i] - b[i]))
		tail = add32NoFMA(tail, mul32NoFMA(d, d))
	}
	left := add32NoFMA(add32NoFMA(lanes[0], lanes[1]), add32NoFMA(lanes[2], lanes[3]))
	right := add32NoFMA(add32NoFMA(lanes[4], lanes[5]), add32NoFMA(lanes[6], lanes[7]))
	return add32NoFMA(add32NoFMA(left, right), tail)
}

func refDot64(a, b []float32) float64 {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	var lanes [Block]float64
	i := 0
	for ; i+Block <= n; i += Block {
		for k := 0; k < Block; k++ {
			lanes[k] = add64NoFMA(lanes[k], mul64NoFMA(float64(a[i+k]), float64(b[i+k])))
		}
	}
	var tail float64
	for ; i < n; i++ {
		tail = add64NoFMA(tail, mul64NoFMA(float64(a[i]), float64(b[i])))
	}
	left := add64NoFMA(add64NoFMA(lanes[0], lanes[1]), add64NoFMA(lanes[2], lanes[3]))
	right := add64NoFMA(add64NoFMA(lanes[4], lanes[5]), add64NoFMA(lanes[6], lanes[7]))
	return add64NoFMA(add64NoFMA(left, right), tail)
}

func refSumSq64(a []float32) float64 {
	return refDot64(a, a)
}

func refSumSqF64(a []float64) float64 {
	n := len(a)
	var lanes [Block]float64
	i := 0
	for ; i+Block <= n; i += Block {
		for k := 0; k < Block; k++ {
			lanes[k] = add64NoFMA(lanes[k], mul64NoFMA(a[i+k], a[i+k]))
		}
	}
	var tail float64
	for ; i < n; i++ {
		tail = add64NoFMA(tail, mul64NoFMA(a[i], a[i]))
	}
	left := add64NoFMA(add64NoFMA(lanes[0], lanes[1]), add64NoFMA(lanes[2], lanes[3]))
	right := add64NoFMA(add64NoFMA(lanes[4], lanes[5]), add64NoFMA(lanes[6], lanes[7]))
	return add64NoFMA(add64NoFMA(left, right), tail)
}

func TestBlockConstant(t *testing.T) {
	if Block != 8 {
		t.Fatalf("Block = %d, want 8", Block)
	}
}

func TestReductionsBitExactAgainstOracle(t *testing.T) {
	lengths := []int{0, 1, 2, 3, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 384, 768, 1536, 1537}
	for _, n := range lengths {
		a32 := makeDeterministicF32(n, 0x1001+uint64(n))
		b32 := makeDeterministicF32(n, 0x2002+uint64(n))
		a64 := makeDeterministicF64(n, 0x3003+uint64(n))

		if got, want := math.Float32bits(Dot32(a32, b32)), math.Float32bits(refDot32(a32, b32)); got != want {
			t.Fatalf("Dot32(n=%d): got bits 0x%08x, want 0x%08x", n, got, want)
		}
		if got, want := math.Float32bits(SumSq32(a32)), math.Float32bits(refSumSq32(a32)); got != want {
			t.Fatalf("SumSq32(n=%d): got bits 0x%08x, want 0x%08x", n, got, want)
		}
		if got, want := math.Float32bits(L2Sq32(a32, b32)), math.Float32bits(refL2Sq32(a32, b32)); got != want {
			t.Fatalf("L2Sq32(n=%d): got bits 0x%08x, want 0x%08x", n, got, want)
		}
		if got, want := math.Float64bits(Dot64(a32, b32)), math.Float64bits(refDot64(a32, b32)); got != want {
			t.Fatalf("Dot64(n=%d): got bits 0x%016x, want 0x%016x", n, got, want)
		}
		if got, want := math.Float64bits(SumSq64(a32)), math.Float64bits(refSumSq64(a32)); got != want {
			t.Fatalf("SumSq64(n=%d): got bits 0x%016x, want 0x%016x", n, got, want)
		}
		if got, want := math.Float64bits(SumSqF64(a64)), math.Float64bits(refSumSqF64(a64)); got != want {
			t.Fatalf("SumSqF64(n=%d): got bits 0x%016x, want 0x%016x", n, got, want)
		}
	}
}

func TestGoldenBitVectors(t *testing.T) {
	// Fixed 1537-element (non-multiple of 8, realistic embedding dimension + 1)
	// golden vectors pin exact cross-ISA IEEE-754 bit representations.
	a32 := makeDeterministicF32(1537, 0xCAFEBABE00000001)
	b32 := makeDeterministicF32(1537, 0xDEADBEEF00000002)
	a64 := makeDeterministicF64(1537, 0x0123456789ABCDEF)

	// Independently computed IEEE-754 non-FMA golden bit patterns for the
	// 1537-element vectors above. Any compiler FMA regression, precision drift,
	// or reduction tree reordering fails immediately across every ISA.
	const (
		goldenDot32    uint32 = 0x42162588
		goldenSumSq32  uint32 = 0x45005e88
		goldenL2Sq32   uint32 = 0x457d75a4
		goldenDot64    uint64 = 0x4042c4b00582d3e0
		goldenSumSq64  uint64 = 0x40a00bd11b3ceae5
		goldenSumSqF64 uint64 = 0x409eebc155f87790
	)

	if got := math.Float32bits(Dot32(a32, b32)); got != goldenDot32 {
		t.Fatalf("Dot32 golden mismatch: got 0x%08x want 0x%08x", got, goldenDot32)
	}
	if got := math.Float32bits(SumSq32(a32)); got != goldenSumSq32 {
		t.Fatalf("SumSq32 golden mismatch: got 0x%08x want 0x%08x", got, goldenSumSq32)
	}
	if got := math.Float32bits(L2Sq32(a32, b32)); got != goldenL2Sq32 {
		t.Fatalf("L2Sq32 golden mismatch: got 0x%08x want 0x%08x", got, goldenL2Sq32)
	}
	if got := math.Float64bits(Dot64(a32, b32)); got != goldenDot64 {
		t.Fatalf("Dot64 golden mismatch: got 0x%016x want 0x%016x", got, goldenDot64)
	}
	if got := math.Float64bits(SumSq64(a32)); got != goldenSumSq64 {
		t.Fatalf("SumSq64 golden mismatch: got 0x%016x want 0x%016x", got, goldenSumSq64)
	}
	if got := math.Float64bits(SumSqF64(a64)); got != goldenSumSqF64 {
		t.Fatalf("SumSqF64 golden mismatch: got 0x%016x want 0x%016x", got, goldenSumSqF64)
	}

	// Cross-check the oracle matches the pinned golden bits as well.
	if got := math.Float32bits(refDot32(a32, b32)); got != goldenDot32 {
		t.Fatalf("refDot32 golden mismatch: got 0x%08x want 0x%08x", got, goldenDot32)
	}
	if got := math.Float64bits(refSumSqF64(a64)); got != goldenSumSqF64 {
		t.Fatalf("refSumSqF64 golden mismatch: got 0x%016x want 0x%016x", got, goldenSumSqF64)
	}

	// Hardcoded canonical golden bits verified across IEEE-754 non-FMA execution:
	// Exact hand-constructed small vectors whose bit outputs are invariant
	// across every conforming IEEE-754 implementation.
	t.Run("exact_hand_constructed", func(t *testing.T) {
		u32 := []float32{
			1.5, -2.25, 3.125, -4.0625, 0.5, -0.25, 0.125, -0.0625,
			-1.5, 2.25, -3.125, 4.0625, 0.5, 0.25, 0.125, 0.0625,
			0.75,
		}
		v32 := []float32{
			0.5, 1.0, -0.5, 0.25, 2.0, -4.0, 8.0, -16.0,
			0.5, 1.0, -0.5, 0.25, 2.0, 4.0, 8.0, 16.0,
			-0.5,
		}
		// Exact dyadic rationals -> zero rounding error in any lane:
		// Block 0 products: 0.75, -2.25, -1.5625, -1.015625, 1.0, 1.0, 1.0, 1.0
		// Block 1 products: -0.75, 2.25, 1.5625, 1.015625, 1.0, 1.0, 1.0, 1.0
		// Lane sums: s0=0, s1=0, s2=0, s3=0, s4=2, s5=2, s6=2, s7=2 => sum = 8.0
		// Tail: 0.75 * -0.5 = -0.375 => total = 7.625 (0x40f40000 in IEEE-754 f32, 0x401e800000000000 in f64)
		if got := math.Float32bits(Dot32(u32, v32)); got != 0x40f40000 {
			t.Fatalf("Dot32 exact dyadic = 0x%08x, want 0x40f40000 (7.625)", got)
		}
		if got := math.Float64bits(Dot64(u32, v32)); got != 0x401e800000000000 {
			t.Fatalf("Dot64 exact dyadic = 0x%016x, want 0x401e800000000000 (7.625)", got)
		}
	})
}

func TestFMABarrierBitExact(t *testing.T) {
	// Prove FMA fusion is actually barred on targets with native FMA instructions
	// (arm64, ppc64le, ppc64, s390x, amd64-v3).
	//
	// Case 1 (Dot32):
	//   a = 1 + 2^-13, b = 1 - 2^-13 -> exact a*b = 1 - 2^-26.
	//   With FMA barrier: float32(a*b) rounds to 1.0; then (-1.0) + 1.0 == +0.0 (0x00000000).
	//   Without FMA barrier (fused): FMA(a, b, -1.0) == -2^-26 (0xb2800000 != 0).
	t.Run("Dot32_no_fma", func(t *testing.T) {
		a := make([]float32, 16)
		b := make([]float32, 16)
		// Block 0 puts -1.0 into every lane s0..s7.
		for k := 0; k < Block; k++ {
			a[k] = -1.0
			b[k] = 1.0
		}
		// Block 1 adds (1 + 2^-13)*(1 - 2^-13) to every lane s0..s7.
		p := float32(1.0) + float32(1.0/(1<<13))
		q := float32(1.0) - float32(1.0/(1<<13))
		for k := 0; k < Block; k++ {
			a[Block+k] = p
			b[Block+k] = q
		}
		if got := math.Float32bits(Dot32(a, b)); got != 0x00000000 {
			t.Fatalf("Dot32 FMA barrier broken: got 0x%08x (%g), want 0x00000000 (+0.0)", got, math.Float32frombits(got))
		}
		// Also test tail loop FMA barrier (length < Block).
		aTail := []float32{-1.0, p}
		bTail := []float32{1.0, q}
		if got := math.Float32bits(Dot32(aTail, bTail)); got != 0x00000000 {
			t.Fatalf("Dot32 tail FMA barrier broken: got 0x%08x (%g), want 0x00000000", got, math.Float32frombits(got))
		}
	})

	// Case 2 (SumSq32 & L2Sq32):
	//   x = 1 + 2^-13 -> exact x*x = 1 + 2^-12 + 2^-26.
	//   float32(x*x) rounds to 1 + 2^-12 (even LSB; half-ULP is 2^-24).
	//   Seed lane 0 with (2^-12)^2 = 2^-24 (exact half-ULP of 1 + 2^-12):
	//   - FMA barred: 2^-24 + (1 + 2^-12) ties to even => 1 + 2^-12 (0x3f800800).
	//   - FMA fused:  FMA(x, x, 2^-24) = 1 + 2^-12 + 2^-24 + 2^-26 > half-ULP => 1 + 2^-12 + 2^-23 (0x3f800801).
	t.Run("SumSq32_L2Sq32_no_fma", func(t *testing.T) {
		a := make([]float32, 16)
		z := make([]float32, 16)
		a[0] = float32(1.0 / (1 << 12))                // s0 = 2^-24
		a[Block] = float32(1.0) + float32(1.0/(1<<13)) // x = 1 + 2^-13
		wantBits := math.Float32bits(float32(1.0) + float32(1.0/(1<<12)))
		if wantBits != 0x3f800800 {
			t.Fatalf("sanity check failed: wantBits = 0x%08x", wantBits)
		}
		if got := math.Float32bits(SumSq32(a)); got != wantBits {
			t.Fatalf("SumSq32 FMA barrier broken: got 0x%08x, want 0x%08x", got, wantBits)
		}
		if got := math.Float32bits(L2Sq32(a, z)); got != wantBits {
			t.Fatalf("L2Sq32 FMA barrier broken: got 0x%08x, want 0x%08x", got, wantBits)
		}
	})

	// Case 3 (SumSqF64):
	//   x = 1 + 2^-27 -> exact x*x = 1 + 2^-26 + 2^-54.
	//   float64(x*x) rounds to 1 + 2^-26 (even LSB; half-ULP is 2^-53).
	//   Wait: 2^-53 is not a square of a rational power of 2 (53 is odd), so seed
	//   two prior blocks of (2^-27)^2 = 2^-54 in lane 0 so s0 = 2^-54 + 2^-54 = 2^-53!
	//   - FMA barred: 2^-53 + (1 + 2^-26) ties to even => 1 + 2^-26 (0x3ff0000004000000).
	//   - FMA fused:  FMA(x, x, 2^-53) = 1 + 2^-26 + 2^-53 + 2^-54 > half-ULP => 0x3ff0000004000001.
	t.Run("SumSqF64_no_fma", func(t *testing.T) {
		a := make([]float64, 24)
		a[0] = math.Ldexp(1.0, -27)     // s0 = 2^-54
		a[Block] = math.Ldexp(1.0, -27) // s0 = 2^-53
		a[2*Block] = 1.0 + math.Ldexp(1.0, -27)
		wantBits := math.Float64bits(1.0 + math.Ldexp(1.0, -26))
		if wantBits != 0x3ff0000004000000 {
			t.Fatalf("sanity check failed: wantBits = 0x%016x", wantBits)
		}
		if got := math.Float64bits(SumSqF64(a)); got != wantBits {
			t.Fatalf("SumSqF64 FMA barrier broken: got 0x%016x, want 0x%016x", got, wantBits)
		}
		// Tail loop check.
		tail := []float64{math.Ldexp(1.0, -27), math.Ldexp(1.0, -27), 1.0 + math.Ldexp(1.0, -27)}
		if got := math.Float64bits(SumSqF64(tail)); got != wantBits {
			t.Fatalf("SumSqF64 tail FMA barrier broken: got 0x%016x, want 0x%016x", got, wantBits)
		}
	})
}

func TestEdgeCases(t *testing.T) {
	if Dot32(nil, nil) != 0 || SumSq32(nil) != 0 || L2Sq32(nil, nil) != 0 ||
		Dot64(nil, nil) != 0 || SumSq64(nil) != 0 || SumSqF64(nil) != 0 {
		t.Fatal("nil slices must return 0")
	}

	// Mismatched lengths use min(len(a), len(b)).
	a := makeDeterministicF32(25, 11)
	b := makeDeterministicF32(13, 22)
	if math.Float32bits(Dot32(a, b)) != math.Float32bits(Dot32(a[:13], b)) {
		t.Fatal("Dot32 mismatched lengths did not clamp to min")
	}
	if math.Float32bits(Dot32(b, a)) != math.Float32bits(Dot32(b, a[:13])) {
		t.Fatal("Dot32 mismatched lengths (short first) did not clamp to min")
	}
	if math.Float32bits(L2Sq32(a, b)) != math.Float32bits(L2Sq32(a[:13], b)) {
		t.Fatal("L2Sq32 mismatched lengths did not clamp to min")
	}
	if math.Float64bits(Dot64(a, b)) != math.Float64bits(Dot64(a[:13], b)) {
		t.Fatal("Dot64 mismatched lengths did not clamp to min")
	}
}

// TestNoPerArchBody enforces that pkg/simd stays a single portable pure-Go body
// with zero assembly files, zero cgo, zero per-arch/OS filename suffixes, and
// zero //go:build or // +build divergence across all architectures.
func TestNoPerArchBody(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir(.): %v", err)
	}

	forbiddenSuffixes := []string{
		"_amd64.go", "_arm64.go", "_arm.go", "_386.go",
		"_ppc64.go", "_ppc64le.go", "_s390x.go", "_riscv64.go",
		"_mips.go", "_mips64.go", "_loong64.go", "_wasm.go",
		"_linux.go", "_darwin.go", "_aix.go", "_windows.go", "_freebsd.go",
		"_generic.go", "_purego.go", "_noasm.go", "_asm.go",
	}

	requiredFuncs := map[string]int{
		"Dot32":    0,
		"SumSq32":  0,
		"L2Sq32":   0,
		"Dot64":    0,
		"SumSq64":  0,
		"SumSqF64": 0,
	}
	blockConstCount := 0

	fset := token.NewFileSet()
	for _, entry := range entries {
		if entry.IsDir() {
			t.Errorf("unexpected subdirectory %q in pkg/simd (no per-arch subpackages allowed)", entry.Name())
			continue
		}
		name := entry.Name()
		ext := strings.ToLower(filepath.Ext(name))
		switch ext {
		case ".s", ".c", ".h", ".cc", ".cpp", ".o", ".syso":
			t.Errorf("forbidden native/assembly file %q in pkg/simd", name)
			continue
		case ".go":
		default:
			continue
		}

		lowName := strings.ToLower(name)
		for _, suf := range forbiddenSuffixes {
			if strings.HasSuffix(lowName, suf) {
				t.Errorf("forbidden arch/OS-divergent filename %q in pkg/simd", name)
			}
		}

		file, err := parser.ParseFile(fset, name, nil, parser.ParseComments)
		if err != nil {
			t.Fatalf("ParseFile(%s): %v", name, err)
		}

		// Forbid build constraint directives anywhere in pkg/simd.
		for _, cg := range file.Comments {
			for _, c := range cg.List {
				trimmed := strings.TrimSpace(c.Text)
				if strings.HasPrefix(trimmed, "//go:build") || strings.HasPrefix(trimmed, "// +build") {
					t.Errorf("%s: forbidden build tag directive %q (single-body pure Go required)", name, trimmed)
				}
			}
		}

		isTest := strings.HasSuffix(name, "_test.go")
		for _, imp := range file.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			if p == "C" {
				t.Errorf("%s: forbidden cgo import \"C\"", name)
			}
			if !isTest && (p == "unsafe" || strings.Contains(p, ".")) {
				t.Errorf("%s: forbidden non-pure-stdlib import %q in pkg/simd production code", name, p)
			}
		}

		if !isTest {
			for _, decl := range file.Decls {
				switch d := decl.(type) {
				case *ast.FuncDecl:
					if d.Recv == nil {
						if _, ok := requiredFuncs[d.Name.Name]; ok {
							requiredFuncs[d.Name.Name]++
						}
					}
				case *ast.GenDecl:
					if d.Tok == token.CONST {
						for _, spec := range d.Specs {
							vs, ok := spec.(*ast.ValueSpec)
							if !ok {
								continue
							}
							for _, id := range vs.Names {
								if id.Name == "Block" {
									blockConstCount++
								}
							}
						}
					}
				}
			}
		}
	}

	if blockConstCount != 1 {
		t.Errorf("expected exactly 1 Block const declaration, found %d", blockConstCount)
	}
	for fn, cnt := range requiredFuncs {
		if cnt != 1 {
			t.Errorf("expected exactly 1 declaration of %s, found %d", fn, cnt)
		}
	}
}

func BenchmarkDot32_1536(b *testing.B) {
	x := makeDeterministicF32(1536, 1)
	y := makeDeterministicF32(1536, 2)
	b.ResetTimer()
	var sink float32
	for i := 0; i < b.N; i++ {
		sink += Dot32(x, y)
	}
	_ = sink
}

func BenchmarkDot64_1536(b *testing.B) {
	x := makeDeterministicF32(1536, 1)
	y := makeDeterministicF32(1536, 2)
	b.ResetTimer()
	var sink float64
	for i := 0; i < b.N; i++ {
		sink += Dot64(x, y)
	}
	_ = sink
}
