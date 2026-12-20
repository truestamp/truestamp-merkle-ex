// Copyright (c) 2025-2026 Truestamp, Inc.
// SPDX-License-Identifier: Apache-2.0
//
// Quotes error-message prefixes from github.com/transparency-dev/merkle at
// v0.0.3-0.20261202192759-29b90f24a06d (Apache-2.0, Copyright Google LLC),
// proof/verify.go: "index is beyond size" (:90), "leafHash has unexpected size"
// (:93), "wrong proof size" (:98, :222, :256), "has unexpected size" (:47),
// "size2 (" (:153), "consistency proof from empty tree is meaningless" (:155),
// "size1=size2, but proof is not empty" (:158), "empty proof" (:162), "does not
// match expected root" (:33) and "subRoot has unexpected size" (:207). The
// upstream license is vendored as LICENSE-transparency-dev-merkle; see NOTICE.

package main

// The -ours mode: truestamp_merkle's own known answers (vectors/merkle.json)
// checked with this implementation, through interop/go/ours. Roots come from
// testonly.Tree and compact.Range, which must agree. Proofs are generated two
// ways that must agree: testonly.Tree's, and Tessera's way, from proof.Inclusion
// and proof.Consistency's node IDs, each node's hash fetched as the root of its
// leaves, folded by Nodes.Rehash. The node IDs themselves must be the file's
// subtrees, in order.

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/transparency-dev/merkle/compact"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/merkle/testonly"
	"github.com/truestamp/truestamp-merkle-ex/interop/go/ours"
)

var hasher = rfc6962.DefaultHasher

func checkOurs(path string) (string, []string) {
	return ours.Check(path, ours.Impl{
		LeafHash:         hasher.HashLeaf,
		Root:             oursRoot,
		InclusionProof:   oursInclusion,
		ConsistencyProof: oursConsistency,
		InclusionSubtrees: func(index, size uint64) ([]ours.Subtree, error) {
			nodes, err := proof.Inclusion(index, size)
			return *subtreeList(nodes.IDs), err
		},
		ConsistencySubtrees: func(size1, size2 uint64) ([]ours.Subtree, error) {
			nodes, err := proof.Consistency(size1, size2)
			return *subtreeList(nodes.IDs), err
		},
		VerifyInclusion: func(leafHash []byte, index, size uint64, path [][]byte, root []byte) error {
			return proof.VerifyInclusion(hasher, index, size, leafHash, path, root)
		},
		VerifyConsistency: func(size1, size2 uint64, path [][]byte, root1, root2 []byte) error {
			return proof.VerifyConsistency(hasher, size1, size2, path, root1, root2)
		},
		Reasons: map[string][]string{
			"inclusion:index_out_of_range":  {"index is beyond size"},
			"inclusion:wrong_path_length":   {"wrong proof size"},
			"inclusion:invalid_node":        {"has unexpected size"},
			"inclusion:invalid_leaf":        {"leafHash has unexpected size"},
			"consistency:size_out_of_range": {"size2 (", "consistency proof from empty tree is meaningless"},
			"consistency:wrong_path_length": {"wrong proof size", "size1=size2, but proof is not empty", "empty proof"},
			"consistency:invalid_node":      {"has unexpected size"},
			"consistency:invalid_root":      {"subRoot has unexpected size"},
			"consistency:old_root_mismatch": {"does not match expected root"},
		},
		// Equal sizes return root1 without the 32-byte check every other case makes, so
		// any two equal roots verify. A Tessera client never asks: LogStateTracker.Update
		// returns before verifying when the size has not grown.
		Lax: map[string]string{
			"consistency_refusals: equal sizes, an empty path and an old root of 31 bytes": "proof/verify.go:156-160: equal sizes return root1 unchecked",
		},
	})
}

// oursRoot is testonly.Tree's root, which must be compact.Range's (which has none for
// the empty tree).
func oursRoot(leaves [][]byte) ([]byte, error) {
	tree := testonly.New(hasher)
	tree.AppendData(leaves...)
	if len(leaves) == 0 {
		return tree.Hash(), nil
	}
	rng := (&compact.RangeFactory{Hash: hasher.HashChildren}).NewEmptyRange(0)
	for _, l := range leaves {
		if err := rng.Append(hasher.HashLeaf(l), nil); err != nil {
			return nil, err
		}
	}
	root, err := rng.GetRootHash(nil)
	if err != nil {
		return nil, err
	}
	if string(root) != string(tree.Hash()) {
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
	return agree(leaves, nodes, func(t *testonly.Tree) ([][]byte, error) { return t.InclusionProof(index, size) })
}

func oursConsistency(leaves [][]byte, size1 uint64) ([][]byte, error) {
	size2 := uint64(len(leaves))
	nodes, err := proof.Consistency(size1, size2)
	if err != nil {
		return nil, err
	}
	return agree(leaves, nodes, func(t *testonly.Tree) ([][]byte, error) { return t.ConsistencyProof(size1, size2) })
}

// agree builds a proof Tessera's way, fetching each node ID's hash and folding them with
// Nodes.Rehash, and returns it if testonly.Tree's proof is the same.
func agree(leaves [][]byte, nodes proof.Nodes, fromTree func(*testonly.Tree) ([][]byte, error)) ([][]byte, error) {
	fetched := make([][]byte, len(nodes.IDs))
	for i, id := range nodes.IDs {
		begin, end := id.Coverage()
		fetched[i] = refRootHash(leaves[begin:end], hasher)
	}
	rehashed, err := nodes.Rehash(fetched, hasher.HashChildren)
	if err != nil {
		return nil, err
	}
	tree := testonly.New(hasher)
	tree.AppendData(leaves...)
	want, err := fromTree(tree)
	if err != nil {
		return nil, err
	}
	if !slices.EqualFunc(rehashed, want, bytes.Equal) {
		return nil, fmt.Errorf("Nodes.Rehash gives %x, testonly.Tree %x", rehashed, want)
	}
	return rehashed, nil
}
