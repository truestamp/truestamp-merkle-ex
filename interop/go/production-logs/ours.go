// Copyright (c) 2025-2026 Truestamp, Inc.
// SPDX-License-Identifier: Apache-2.0
//
// Quotes error-message fragments from github.com/transparency-dev/merkle@v0.0.2
// (Apache-2.0, Copyright Google LLC), proof/verify.go: "does not match expected
// root" (:33), "index is beyond size" (:59), "leafHash has unexpected size" (:62),
// "wrong proof size" (:67, :107), "size2 (" (:81), "size1=size2, but proof is not
// empty" (:84), "expected empty proof" (:90) and "empty proof" (:94). License text:
// LICENSE-transparency-dev-merkle; see NOTICE.

package main

// The -ours mode: truestamp_merkle's own known answers (vectors/merkle.json)
// checked with transparency-dev/merkle v0.0.2, the verifier of this program's
// fixture, through interop/go/ours.
//
// Roots come from compact.Range (rfc6962's EmptyRoot for no leaves, which
// compact.Range has no root for) and testonly.Tree, which must agree. Proofs are
// generated two ways that must agree: testonly.Tree's, and from the node IDs of
// proof.Inclusion and proof.Consistency, each node's hash taken as compact.Range's
// root of its leaves and folded by Nodes.Rehash, as a log serving tiles builds
// them. The node IDs must be the file's subtrees, in order.
//
// v0.0.2 checks the leaf hash's length but not a node's (verify.go:57-73), and
// takes any tree as consistent with the empty one when the proof is empty
// (:82-92). Later versions refuse both.

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/merkle/testonly"
	"github.com/truestamp/truestamp-merkle-ex/interop/go/ours"
)

var oursHasher = rfc6962.DefaultHasher

func checkOurs(path string) (string, []string) {
	summary, errs := ours.Check(path, ours.Impl{
		LeafHash:         oursHasher.HashLeaf,
		Root:             oursRoot,
		InclusionProof:   oursInclusion,
		ConsistencyProof: oursConsistency,
		InclusionSubtrees: func(index, size uint64) ([]ours.Subtree, error) {
			nodes, err := proof.Inclusion(index, size)
			return oursSubtrees(nodes), err
		},
		ConsistencySubtrees: func(size1, size2 uint64) ([]ours.Subtree, error) {
			nodes, err := proof.Consistency(size1, size2)
			return oursSubtrees(nodes), err
		},
		VerifyInclusion: func(leafHash []byte, index, size uint64, path [][]byte, root []byte) error {
			return proof.VerifyInclusion(oursHasher, index, size, leafHash, path, root)
		},
		VerifyConsistency: func(size1, size2 uint64, path [][]byte, root1, root2 []byte) error {
			return proof.VerifyConsistency(oursHasher, size1, size2, path, root1, root2)
		},
		Reasons: map[string][]string{
			"inclusion:index_out_of_range":  {"index is beyond size"},
			"inclusion:wrong_path_length":   {"wrong proof size"},
			"inclusion:invalid_leaf":        {"leafHash has unexpected size"},
			"consistency:size_out_of_range": {"size2 (", "expected empty proof"},
			"consistency:wrong_path_length": {"wrong proof size", "size1=size2, but proof is not empty", "empty proof"},
			"consistency:invalid_node":      {"does not match expected root"},
			"consistency:invalid_root":      {"does not match expected root"},
			"consistency:old_root_mismatch": {"does not match expected root"},
		},
		Lax: map[string]string{
			"consistency_refusals: equal sizes, an empty path and an old root of 31 bytes": "transparency-dev/merkle v0.0.2 proof/verify.go:82-86: equal sizes compare root1 with root2 and check neither's length",
			"inclusion_refusals: a node of 31 bytes":                                       "v0.0.2 checks no node's length: it is hashed in as given (verify.go:57-73)",
			"inclusion_refusals: a node of 33 bytes":                                       "v0.0.2 checks no node's length: it is hashed in as given (verify.go:57-73)",
			"inclusion_refusals: a node of 64 bytes":                                       "v0.0.2 checks no node's length: it is hashed in as given (verify.go:57-73)",
			"inclusion_refusals: an empty node":                                            "v0.0.2 checks no node's length: it is hashed in as given (verify.go:57-73)",
			"consistency_refusals: from size 0, empty, from the empty root":                "any size is consistent with size 0 when the proof is empty (verify.go:87-92)",
			"consistency_refusals: from size 0 to size 0":                                  "equal sizes with equal roots and no nodes are consistent, size 0 included (verify.go:82-86)",
		},
	})
	return "transparency-dev/merkle v0.0.2: " + summary, errs
}

// oursRoot is compact.Range's root (tdmRoot in build.go), which must be
// testonly.Tree's.
func oursRoot(leaves [][]byte) ([]byte, error) {
	root, tree := tdmRoot(oursLeafHashes(leaves)), oursTree(leaves)
	if !bytes.Equal(root, tree.Hash()) {
		return nil, fmt.Errorf("compact.Range root %x, testonly.Tree root %x", root, tree.Hash())
	}
	return root, nil
}

func oursInclusion(leaves [][]byte, index uint64) ([][]byte, error) {
	size := uint64(len(leaves))
	nodes, err := proof.Inclusion(index, size)
	if err != nil {
		return nil, err
	}
	return oursAgree(leaves, nodes, func(t *testonly.Tree) ([][]byte, error) { return t.InclusionProof(index, size) })
}

func oursConsistency(leaves [][]byte, size1 uint64) ([][]byte, error) {
	size2 := uint64(len(leaves))
	nodes, err := proof.Consistency(size1, size2)
	if err != nil {
		return nil, err
	}
	return oursAgree(leaves, nodes, func(t *testonly.Tree) ([][]byte, error) { return t.ConsistencyProof(size1, size2) })
}

// oursAgree builds a proof from its node IDs, each node's hash compact.Range's root
// of the leaves it covers, folded by Nodes.Rehash, and returns it if testonly.Tree's
// proof is the same.
func oursAgree(leaves [][]byte, nodes proof.Nodes, fromTree func(*testonly.Tree) ([][]byte, error)) ([][]byte, error) {
	lh := oursLeafHashes(leaves)
	fetched := make([][]byte, len(nodes.IDs))
	for i, id := range nodes.IDs {
		begin, end := id.Coverage()
		fetched[i] = tdmRoot(lh[begin:end])
	}
	rehashed, err := nodes.Rehash(fetched, oursHasher.HashChildren)
	if err != nil {
		return nil, err
	}
	want, err := fromTree(oursTree(leaves))
	if err != nil {
		return nil, err
	}
	if !slices.EqualFunc(rehashed, want, bytes.Equal) {
		return nil, fmt.Errorf("Nodes.Rehash gives %x, testonly.Tree %x", rehashed, want)
	}
	return rehashed, nil
}

func oursLeafHashes(leaves [][]byte) [][]byte {
	lh := make([][]byte, len(leaves))
	for i, l := range leaves {
		lh[i] = oursHasher.HashLeaf(l)
	}
	return lh
}

func oursTree(leaves [][]byte) *testonly.Tree {
	t := testonly.New(oursHasher)
	t.AppendData(leaves...)
	return t
}

func oursSubtrees(nodes proof.Nodes) []ours.Subtree {
	out := make([]ours.Subtree, len(nodes.IDs))
	for i, id := range nodes.IDs {
		out[i] = ours.Subtree{uint64(id.Level), id.Index}
	}
	return out
}
