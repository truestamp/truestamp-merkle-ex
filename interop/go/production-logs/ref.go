// Copyright (c) 2025-2026 Truestamp, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

// The RFC 9162 section 2.1 reference is interop/go/ours', written from the RFC text
// alone. It shares no code with any upstream module, so every value in the fixture
// is checked twice: once by transparency-dev/merkle v0.0.2 and once by the
// reference. What this file adds is the shape of a path: which side each node is
// on.

import "github.com/truestamp/truestamp-merkle-ex/interop/go/ours"

var ref = ours.RFC9162

// refSiblingLeft gives, for PATH(m, D[n]) bottom to top, whether each element
// is a left sibling (combined as SHA-256(0x01 || p || r)).
func refSiblingLeft(m, n uint64) []bool {
	if m >= n {
		return nil
	}
	var d []bool
	for w := (ours.Walk{FN: m, SN: n - 1}); w.SN != 0; {
		d = append(d, w.Step())
	}
	return d
}

// refIndexFromSides finds the unique leaf index m < n whose RFC 9162 path has
// exactly the given sibling sides (bottom to top), walking the RFC 9162 split
// from the top. ok is false when no index of a tree of size n fits.
func refIndexFromSides(n uint64, siblingLeft []bool) (uint64, bool) {
	if n == 0 {
		return 0, false
	}
	off, size := uint64(0), n
	for i := len(siblingLeft) - 1; i >= 0; i-- {
		if size <= 1 {
			return 0, false
		}
		k := ours.Split(size)
		if siblingLeft[i] {
			off += k
			size -= k
		} else {
			size = k
		}
	}
	if size != 1 {
		return 0, false
	}
	return off, true
}
