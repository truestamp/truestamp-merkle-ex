// Copyright (c) 2025-2026 Truestamp, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

// The independent RFC 9162 section 2.1 reference is interop/go/ours', written from
// the RFC text and used only to judge conformance. It never produces a fixture
// value: every value in the fixture file comes from an upstream literal or from the
// implementation.

import (
	"crypto/sha256"
	"fmt"
	"strings"

	"github.com/truestamp/truestamp-merkle-ex/interop/go/ours"
)

// rfc is the reference. cometbft holds an index and a total as int64, so the program
// asks rfc.VerifyInclusionInt64, where a negative one fails: the RFC's are unsigned.
var rfc = ours.RFC9162

// rfcSHA256 is plain SHA-256, used only to confirm that a leaf datum is the
// SHA-256 of an upstream literal.
func rfcSHA256(d []byte) []byte {
	h := sha256.Sum256(d)
	return h[:]
}

// rfcFnSnTrace replays only the index bookkeeping of the section 2.1.3.2 loop
// (steps 2, 4a, 4b and 4c, no hashing) for a path of pathLen elements and
// returns the (fn, sn) pair before each step and after the last one, as
// "fn,sn -> fn,sn -> ...". ok is false if step 4a would fail.
func rfcFnSnTrace(leafIndex, treeSize uint64, pathLen int) (trace string, ok bool) {
	w := ours.Walk{FN: leafIndex, SN: treeSize - 1}
	parts := []string{fmt.Sprintf("%d,%d", w.FN, w.SN)}
	for range pathLen {
		if w.SN == 0 {
			return strings.Join(parts, " -> "), false
		}
		w.Step()
		parts = append(parts, fmt.Sprintf("%d,%d", w.FN, w.SN))
	}
	return strings.Join(parts, " -> "), true
}
