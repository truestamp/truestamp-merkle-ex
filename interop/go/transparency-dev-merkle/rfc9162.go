// Copyright (c) 2025-2026 Truestamp, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

// The RFC 9162 verdicts are those of the independent reference in interop/go/ours,
// with no code from the implementation under test: section 2.1.3.2 and section
// 2.1.4.2, with the verdicts the fixture format defines around the latter (a first
// size of 0 or above the second is refused, and equal sizes take an empty path and
// equal hashes). The verdict a case is held to is VerifyInclusionHashes' or
// VerifyConsistencyHashes': the algorithms verify a "hash" against a "root_hash", both
// outputs of HASH, and a path is a list of node hashes, so a value that is not 32
// bytes fails. The bare VerifyInclusion and VerifyConsistency run on whatever bytes
// they are given, which is how the cases that only a length check refuses are found.

import (
	"fmt"
	"strconv"
)

// LeafDataRule is the fixture schema's leaf_data_rule: leaf i, for i from
// First to First+tree_size-1, has data = the encoding of i. Two encodings are
// used in this file: "u16le", 2 bytes, little-endian ([i & 0xff, (i >> 8) &
// 0xff]), defined for i <= 65535 (the compact/range_test.go golden trees),
// and "decimal_ascii", the ASCII decimal digits of i (genEntries,
// strconv.Itoa).
type LeafDataRule struct {
	Encoding string `json:"encoding"`
	First    uint64 `json:"first"`
}

// ruleLeafData returns the data of leaf i under the rule (i is the absolute
// index, First <= i).
func ruleLeafData(r *LeafDataRule, i uint64) ([]byte, error) {
	switch r.Encoding {
	case "u16le":
		if i > 0xffff {
			return nil, fmt.Errorf("u16le: index %d does not fit in 2 bytes", i)
		}
		return []byte{byte(i), byte(i >> 8)}, nil
	case "decimal_ascii":
		return []byte(strconv.FormatUint(i, 10)), nil
	default:
		return nil, fmt.Errorf("unknown leaf_data_rule encoding %q", r.Encoding)
	}
}
