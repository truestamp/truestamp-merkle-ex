// Copyright (c) 2025-2026 Truestamp, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

// The RFC 9162 section 2.1 reference is interop/go/ours', written from the RFC text
// alone, with no code from the module under test. It decides "rfc9162_valid" and
// cross-checks that the module's published roots and paths are RFC 9162 values. It
// never decides "valid" (that is the module's verdict) and never produces a
// published value.

import "github.com/truestamp/truestamp-merkle-ex/interop/go/ours"

var rfc = ours.RFC9162

// refRanges returns the subtree ranges [lo, hi) of the PATH(m, D[n])
// recursion from the whole tree (depth 0) down to the leaf (depth
// len(PATH)). After a verifier has consumed the first j elements of the path,
// the value it holds is the hash of ranges[len(PATH)-j].
func refRanges(m, n uint64) [][2]uint64 {
	lo, hi := uint64(0), n
	out := [][2]uint64{{lo, hi}}
	for hi-lo > 1 {
		k := ours.Split(hi - lo)
		if m-lo < k {
			hi = lo + k
		} else {
			lo = lo + k
		}
		out = append(out, [2]uint64{lo, hi})
	}
	return out
}
