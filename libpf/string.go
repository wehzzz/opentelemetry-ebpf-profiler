// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package libpf // import "go.opentelemetry.io/ebpf-profiler/libpf"

import "strings"

// String is an owned immutable string value. Its zero value (NullString)
// represents the empty string.
type String struct {
	value string
}

// NullString represents the empty String.
var NullString = String{}

// Intern returns an owned String copy of str. Cloning detaches the returned
// value from transient backing buffers (such as pfunsafe.ToString views).
func Intern(str string) String {
	if str == "" {
		return NullString
	}
	return String{value: strings.Clone(str)}
}

// StringFromOwned wraps an already-owned immutable Go string without cloning.
// Callers must guarantee str does not alias a mutable or reused buffer.
func StringFromOwned(str string) String {
	if str == "" {
		return NullString
	}
	return String{value: str}
}

// String returns the underlying Go string.
func (s String) String() string {
	return s.value
}
