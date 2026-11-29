// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package dli

import (
	"errors"
	"fmt"
)

// StatusCode represents an authentic DL/I two-character status code.
// An empty string ("") indicates normal completion, matching classic
// hierarchical DL/I PCB status conventions.
type StatusCode string

const (
	StatusOK StatusCode = ""   // Normal completion
	StatusGE StatusCode = "GE" // Segment not found
	StatusGB StatusCode = "GB" // End of database reached
	StatusGA StatusCode = "GA" // Crossed up a hierarchical level during unqualified sequential retrieval
	StatusGK StatusCode = "GK" // Different segment type returned at same hierarchical level
	StatusII StatusCode = "II" // Duplicate unique key on insert
	StatusDJ StatusCode = "DJ" // No prior Get Hold call before REPL or DLET
	StatusDA StatusCode = "DA" // Sequence/key field modified on REPL
	StatusAC StatusCode = "AC" // Segment not sensitized in VIEW
	StatusAM StatusCode = "AM" // Call verb denied by PROCOPT
	StatusFD StatusCode = "FD" // Deadlock detected
	StatusLB StatusCode = "LB" // Logical link target missing
	StatusLC StatusCode = "LC" // Logical link ON DELETE RESTRICT violation
	StatusAB StatusCode = "AB" // Required SSA missing
	StatusAD StatusCode = "AD" // Invalid call verb or argument
)

// OK reports whether the status code indicates clean success with no warning.
func (s StatusCode) OK() bool {
	return s == StatusOK
}

// HasSegment reports whether the call returned a valid segment occurrence.
// In DL/I semantics, GA and GK are informational boundary crossings that still
// return the retrieved segment.
func (s StatusCode) HasSegment() bool {
	return s == StatusOK || s == StatusGA || s == StatusGK
}

// String returns the printable representation of the status code ("OK" for "").
func (s StatusCode) String() string {
	if s == StatusOK {
		return "OK"
	}
	return string(s)
}

// Description returns a concise human-readable explanation of the status code.
func (s StatusCode) Description() string {
	switch s {
	case StatusOK:
		return "normal completion"
	case StatusGE:
		return "segment not found"
	case StatusGB:
		return "end of database reached"
	case StatusGA:
		return "crossed up hierarchical level"
	case StatusGK:
		return "different segment type at same level"
	case StatusII:
		return "duplicate unique key"
	case StatusDJ:
		return "no prior get-hold call"
	case StatusDA:
		return "key field modified on replace"
	case StatusAC:
		return "segment not sensitized in view"
	case StatusAM:
		return "operation denied by procopt"
	case StatusFD:
		return "deadlock detected"
	case StatusLB:
		return "logical link target missing"
	case StatusLC:
		return "logical link restrict delete violation"
	case StatusAB:
		return "missing required SSA"
	case StatusAD:
		return "invalid DL/I call or argument"
	default:
		return "unknown DL/I status"
	}
}

// Error implements the error interface for non-OK status codes.
func (s StatusCode) Error() string {
	if s == StatusOK {
		return "dli: OK"
	}
	return fmt.Sprintf("dli status %s: %s", string(s), s.Description())
}

// AsError returns nil when s is StatusOK and a *Error otherwise.
func (s StatusCode) AsError() error {
	if s == StatusOK {
		return nil
	}
	return &Error{Status: s, Message: s.Description()}
}

// Error wraps a DL/I StatusCode with contextual message and optional cause.
type Error struct {
	Status  StatusCode
	Message string
	Err     error
}

// NewError creates a DL/I Error carrying status and a contextual message.
func NewError(status StatusCode, msg string) *Error {
	return &Error{Status: status, Message: msg}
}

// WrapError creates a DL/I Error wrapping an underlying error.
func WrapError(status StatusCode, msg string, err error) *Error {
	return &Error{Status: status, Message: msg, Err: err}
}

func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	code := e.Status.String()
	switch {
	case e.Message != "" && e.Err != nil:
		return fmt.Sprintf("dli %s: %s: %v", code, e.Message, e.Err)
	case e.Message != "":
		return fmt.Sprintf("dli %s: %s", code, e.Message)
	case e.Err != nil:
		return fmt.Sprintf("dli %s: %v", code, e.Err)
	default:
		return fmt.Sprintf("dli %s: %s", code, e.Status.Description())
	}
}

func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// Is allows errors.Is(err, dli.StatusGE) to match *Error by StatusCode.
func (e *Error) Is(target error) bool {
	if e == nil {
		return false
	}
	if sc, ok := target.(StatusCode); ok {
		return e.Status == sc
	}
	if other, ok := target.(*Error); ok {
		return e.Status == other.Status
	}
	return false
}

// StatusOf extracts a DL/I StatusCode from an error, defaulting to StatusAD if
// the error is non-nil and does not carry a DL/I status code.
func StatusOf(err error) StatusCode {
	if err == nil {
		return StatusOK
	}
	var de *Error
	if errors.As(err, &de) {
		return de.Status
	}
	var sc StatusCode
	if errors.As(err, &sc) {
		return sc
	}
	return StatusAD
}
