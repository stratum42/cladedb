// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ext

import (
	"go/parser"
	"go/token"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCosineSimilarityDeterministic(t *testing.T) {
	a := []float32{1, 2, 3, 4, 5, 6, 7, 8, 9}
	b := []float32{1, 2, 3, 4, 5, 6, 7, 8, 9}
	got := CosineSimilarity(a, b)
	if math.Abs(float64(got-1.0)) > 1e-6 {
		t.Fatalf("CosineSimilarity(a, a) = %v, want 1.0", got)
	}
	if z := CosineSimilarity(nil, nil); z != 0 {
		t.Fatalf("CosineSimilarity(nil, nil) = %v, want 0", z)
	}
	if z := CosineSimilarity([]float32{1}, []float32{1, 2}); z != 0 {
		t.Fatalf("CosineSimilarity(mismatched lens) = %v, want 0", z)
	}
}

func TestDecisionStateString(t *testing.T) {
	cases := map[DecisionState]string{
		DecisionOpen:          "OPEN",
		DecisionCommitted:     "COMMITTED",
		DecisionAborted:       "ABORTED",
		DecisionIndeterminate: "INDETERMINATE",
	}
	for s, want := range cases {
		if got := s.String(); got != want {
			t.Fatalf("DecisionState(%d).String() = %q, want %q", s, got, want)
		}
	}
}

func TestPkgExtZeroInternalOrBilletImports(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	fset := token.NewFileSet()
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".go") || strings.HasSuffix(ent.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(".", ent.Name()), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("ParseFile(%s): %v", ent.Name(), err)
		}
		for _, imp := range f.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			if strings.Contains(p, "/internal/") || strings.HasPrefix(p, "billet/") {
				t.Fatalf("pkg/ext/%s has forbidden non-public import %q", ent.Name(), p)
			}
		}
	}
}
