// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build goexperiment.billetruntime

package schema

import (
	"billet/decimal"
	"billet/mathcr"
	"billet/picture"
	"fmt"
)

func validateFloat64Literal(raw string) error {
	_, err := mathcr.ParseFloat64(raw)
	return err
}

func validateDec128Literal(raw string) error {
	_, err := decimal.Parse(raw)
	return err
}

func validatePicPattern(pattern string) error {
	_, err := picture.Compile(pattern)
	return err
}

func validatePicDefault(treeName, segName string, f *FieldDef) error {
	lit := f.Default
	spec, err := picture.Compile(f.Pattern)
	if err != nil {
		return err
	}
	switch lit.Kind {
	case LitString:
		if _, err := spec.FormatString(lit.StrVal); err != nil {
			// Also accept an already-formatted string that parses cleanly.
			if spec.IsChar() {
				if _, err2 := spec.ParseString(lit.StrVal); err2 != nil {
					return fmt.Errorf("schema: field %s.%s.%s invalid PIC DEFAULT %q: %w", treeName, segName, f.Name, lit.StrVal, err)
				}
			} else {
				if _, err2 := spec.ParseDec128(lit.StrVal); err2 != nil {
					return fmt.Errorf("schema: field %s.%s.%s invalid PIC DEFAULT %q: %w", treeName, segName, f.Name, lit.StrVal, err)
				}
			}
		}
	case LitInt:
		if _, err := spec.FormatInt(lit.IntVal); err != nil {
			return fmt.Errorf("schema: field %s.%s.%s invalid PIC DEFAULT %d: %w", treeName, segName, f.Name, lit.IntVal, err)
		}
	case LitDecimal:
		d, err := decimal.Parse(lit.Raw)
		if err != nil {
			return err
		}
		if _, err := spec.FormatDec128(d); err != nil {
			return fmt.Errorf("schema: field %s.%s.%s invalid PIC DEFAULT %q: %w", treeName, segName, f.Name, lit.Raw, err)
		}
	default:
		return fmt.Errorf("schema: field %s.%s.%s (PIC) unsupported DEFAULT literal", treeName, segName, f.Name)
	}
	return nil
}
