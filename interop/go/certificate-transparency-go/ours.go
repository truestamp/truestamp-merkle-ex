// Copyright (c) 2025-2026 Truestamp, Inc.
// SPDX-License-Identifier: Apache-2.0
//
// Quotes error-message fragments from github.com/google/certificate-transparency-go
// at v1.0.16 (Apache-2.0, Copyright 2016 Google Inc. All Rights Reserved.),
// merkletree/merkle_verifier.go: "> treeSize" (:86), "leafIndex < 0 or treeSize < 1"
// (:89), "insuficient number of proof components" (:99, upstream's spelling),
// "invalid proof, expected" (:114), "> snapshot2" (:122), "does not match root2"
// (:126), "root1 and root2 match, but proof is non-empty" (:129), "expected empty
// proof" (:138), "empty proof" (:144), "insufficient number of proof components"
// (:171, :197), "failed to verify root1" (:192), "failed to verify root2" (:207)
// and "proof has too many components" (:210). The upstream license is vendored as
// LICENSE-certificate-transparency-go; see NOTICE.

package main

// The -ours mode: truestamp_merkle's own known answers (vectors/merkle.json)
// checked with this module, through interop/go/ours.
//
// The module has a hasher (HashEmpty, HashLeaf, HashChildren) and a verifier
// (VerifyInclusionProof, VerifyInclusionProofByHash and VerifyConsistencyProof),
// but no tree builder and no prover: MerkleTreeInterface and
// FullMerkleTreeInterface are declared and never implemented. So roots come from
// the RFC 9162 reference in interop/go/ours over the module's hasher (rfc9162 in
// main.go), which hashes only through HashLeaf and HashChildren (HashEmpty() for
// no leaves), no proof is generated, and every proof in the file is verified. An
// inclusion proof whose leaf data the file gives is verified both by hash and from
// the data, which must agree.
//
// The verifier takes sizes and indices as int64, so a case past 2^63 - 1 is not
// asked; the program pins how many there are. It does not check the length of a leaf hash, a node or a root: a
// wrong-length value is hashed in like any other. It takes a consistency proof
// from size 0 as valid when the proof is empty (merkle_verifier.go:124-133 when
// both sizes are 0, :135-141 otherwise), and it compares the second root before
// it checks that the proof has no nodes left over (:206-211).

import (
	"math"

	"github.com/truestamp/truestamp-merkle-ex/interop/go/ours"
)

func checkOurs(path string) (string, []string) {
	return ours.Check(path, ours.Impl{
		LeafHash: hasher.HashLeaf,
		Root: func(leaves [][]byte) ([]byte, error) {
			lh := make([][]byte, len(leaves))
			for i, l := range leaves {
				lh[i] = hasher.HashLeaf(l)
			}
			return rfc9162.MTH(lh), nil
		},
		VerifyInclusion: func(leafHash []byte, index, size uint64, path [][]byte, root []byte) error {
			return realVerifier.VerifyInclusionProofByHash(int64(index), int64(size), path, root, leafHash)
		},
		VerifyInclusionData: func(data []byte, index, size uint64, path [][]byte, root []byte) error {
			return realVerifier.VerifyInclusionProof(int64(index), int64(size), path, root, data)
		},
		VerifyConsistency: func(size1, size2 uint64, path [][]byte, root1, root2 []byte) error {
			return realVerifier.VerifyConsistencyProof(int64(size1), int64(size2), root1, root2, path)
		},
		MaxSize: math.MaxInt64,
		PastMax: 15,
		// The module checks no length, so a refusal about a root or a node of the
		// wrong length, and an old root that is not the tree's, is refused because the
		// first root does not match; and a path with nodes left over is refused
		// because the second does not, before the module counts the nodes.
		Reasons: map[string][]string{
			"inclusion:index_out_of_range":  {"> treeSize", "leafIndex < 0 or treeSize < 1"},
			"inclusion:wrong_path_length":   {"insuficient number of proof components", "invalid proof, expected"},
			"consistency:size_out_of_range": {"> snapshot2", "expected empty proof"},
			"consistency:wrong_path_length": {"root1 and root2 match, but proof is non-empty", "does not match root2", "empty proof",
				"insufficient number of proof components", "failed to verify root2", "proof has too many components"},
			"consistency:invalid_node":      {"failed to verify root1"},
			"consistency:invalid_root":      {"failed to verify root1"},
			"consistency:old_root_mismatch": {"failed to verify root1"},
		},
		Lax: map[string]string{
			"consistency_refusals: equal sizes, an empty path and an old root of 31 bytes": "merkle_verifier.go:124-133: equal sizes compare root1 with root2 and check neither's length",
			"inclusion_refusals: a leaf hash of 31 bytes":                                  "no length check on the leaf hash: it is hashed in as given (merkle_verifier.go:84-117)",
			"inclusion_refusals: a leaf hash of 33 bytes":                                  "no length check on the leaf hash: it is hashed in as given (merkle_verifier.go:84-117)",
			"inclusion_refusals: a node of 31 bytes":                                       "no length check on a node: it is hashed in as given (merkle_verifier.go:84-117)",
			"inclusion_refusals: a node of 33 bytes":                                       "no length check on a node: it is hashed in as given (merkle_verifier.go:84-117)",
			"inclusion_refusals: a node of 64 bytes":                                       "no length check on a node: it is hashed in as given (merkle_verifier.go:84-117)",
			"inclusion_refusals: an empty node":                                            "no length check on a node: it is hashed in as given (merkle_verifier.go:84-117)",
			"consistency_refusals: from size 0, empty, from the empty root":                "any size is consistent with size 0 when the proof is empty (merkle_verifier.go:135-141)",
			"consistency_refusals: from size 0 to size 0":                                  "equal sizes with equal roots and no nodes are consistent, size 0 included (merkle_verifier.go:124-133)",
		},
	})
}
