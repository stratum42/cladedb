// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package schema_test

import (
	"testing"

	"github.com/stratum42/cladedb/pkg/schema"
)

func TestPicGrammarParity(t *testing.T) {
	validPatterns := []struct {
		name string
		pic  string
		def  string
	}{
		{"char_code", "AA9999", `'UA1234'`},
		{"date_slash", "99/99/9999", `'11/24/2026'`},
		{"prefix_rep", "(2)A(4)9", `'DL0042'`},
		{"postfix_rep", "A(2)9(4)", `'AA9876'`},
		{"currency_z", "$ZZ,ZZ9.99", `1234.50`},
		{"drifting_dollar", "$$$,$$9.99", `42.10`},
		{"signed_cr", "99999.99CR", `-125.00`},
		{"check_protect", "****9.99", `99.95`},
		{"implied_v", "S9(5)V99", `-123.45`},
	}

	for _, tc := range validPatterns {
		t.Run("valid_"+tc.name, func(t *testing.T) {
			ddl := `
				SPACE db1 TYPE dbspace PAGE 8K LOGGED SIZE 1G;
				TREE T ORG hdam IN db1 {
					SEGMENT R KEY(id) UNIQUE {
						id INT64 NOT NULL;
						val PIC('` + tc.pic + `') DEFAULT ` + tc.def + `;
					}
				}
			`
			if _, err := schema.ParseAndValidate(ddl); err != nil {
				t.Fatalf("expected valid PIC %q (default %s), got error: %v", tc.pic, tc.def, err)
			}
		})
	}

	invalidPatterns := []struct {
		name string
		pic  string
	}{
		{"empty", ""},
		{"z_after_9", "9Z"},
		{"star_after_9", "9*"},
		{"mix_z_star", "Z*9"},
		{"multiple_v", "99V9V9"},
		{"cr_not_at_end", "CR999"},
		{"db_in_char", "AA99DB"},
		{"conflicting_signs", "S999+"},
		{"unknown_sym", "99Q99"},
		{"no_digits", "$."},
		{"too_many_digits", "(35)9"},
		{"bad_rep", "(0)9"},
	}

	for _, tc := range invalidPatterns {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			ddl := `
				SPACE db1 TYPE dbspace PAGE 8K LOGGED SIZE 1G;
				TREE T ORG hdam IN db1 {
					SEGMENT R KEY(id) UNIQUE {
						id INT64 NOT NULL;
						val PIC('` + tc.pic + `');
					}
				}
			`
			if _, err := schema.ParseAndValidate(ddl); err == nil {
				t.Fatalf("expected error for invalid PIC %q, got nil", tc.pic)
			}
		})
	}
}
