// Copyright (c) 2025-2026 Truestamp, Inc.
// SPDX-License-Identifier: Apache-2.0 AND BSD-2-Clause
//
// Quotes error-message fragments from sigsum.org/sigsum-go@v0.14.1 (BSD-2-Clause,
// Copyright (c) 2021, The Sigsum Project Authors), pkg/merkle/verify.go: "index out
// of range" (:104), "path length" (:60, :108), "non-empty consistency path for trees
// of equal size" (:27), "non-empty consistency path for empty old tree" (:38),
// "old root mismatch" (:90) and, in a pin's reason, the comment "Anything is
// consistent with the empty tree" (:35); and pkg/crypto/crypto.go: "unexpected
// length of hex data" (:103). The upstream license is vendored as
// LICENSE-sigsum-go; see NOTICE.

package main

// The -ours mode: truestamp_merkle's own known answers (vectors/merkle.json) checked
// with sigsum-go, through interop/go/ours. Roots and proofs come from merkle.Tree
// (AddLeafHash, GetRootHash, ProveInclusion, ProveConsistency); proofs are verified with
// merkle.VerifyInclusion and merkle.VerifyConsistency. sigsum has no node IDs, so the
// file's subtree lists are not asked of it.
//
// merkle.Tree refuses a leaf hash it already holds (pkg/merkle/tree.go:64-68), so it
// cannot hold the file's "repeated" tree. For a tree with a repeated leaf hash the root
// and proofs are built with merkle.HashLeafNode and merkle.HashInteriorNode in RFC 9162's
// recursions (sigsumMTH, sigsumPath, sigsumProof in reference.go), and the root is confirmed
// with merkle.VerifyInclusionTail over every leaf, whose compact range code takes the
// leaves as given. The OK line counts these.
//
// A hash reaches sigsum's verifiers as a crypto.Hash, [32]byte, through crypto.HashFromHex,
// sigsum's own parser, which refuses any other length. A panic in a verifier is caught
// and becomes its refusal.

import (
	"encoding/hex"
	"fmt"
	"slices"

	"github.com/truestamp/truestamp-merkle-ex/interop/go/ours"
	"sigsum.org/sigsum-go/pkg/crypto"
	"sigsum.org/sigsum-go/pkg/merkle"
)

// repeatedLeafUse counts what the -ours run built for trees merkle.Tree cannot hold.
type repeatedLeafUse struct{ roots, inclusion, consistency int }

func checkOurs(path string) (string, []string) {
	var rep repeatedLeafUse
	summary, errs := ours.Check(path, ours.Impl{
		LeafHash: func(data []byte) []byte {
			h := merkle.HashLeafNode(data)
			return h[:]
		},
		Root: func(leaves [][]byte) ([]byte, error) { return oursRoot(leaves, &rep) },
		InclusionProof: func(leaves [][]byte, index uint64) ([][]byte, error) {
			return oursInclusion(leaves, index, &rep)
		},
		ConsistencyProof: func(leaves [][]byte, size1 uint64) ([][]byte, error) {
			return oursConsistency(leaves, size1, &rep)
		},
		VerifyInclusion:   oursVerifyInclusion,
		VerifyConsistency: oursVerifyConsistency,
		Reasons: map[string][]string{
			"inclusion:index_out_of_range": {"index out of range"},
			"inclusion:wrong_path_length":  {"path length"},
			"inclusion:invalid_node":       {"unexpected length of hex data"},
			"inclusion:invalid_leaf":       {"unexpected length of hex data"},
			// sigsum checks no sizes: size 0 to a larger size with a node is refused for
			// the node, and 7 to 3 by the path length it computes for those sizes.
			"consistency:size_out_of_range": {"non-empty consistency path for empty old tree", "path length"},
			"consistency:wrong_path_length": {"path length", "non-empty consistency path for trees of equal size"},
			"consistency:invalid_node":      {"unexpected length of hex data"},
			"consistency:invalid_root":      {"unexpected length of hex data"},
			"consistency:old_root_mismatch": {"old root mismatch"},
		},
		// merkle.VerifyConsistency takes size 0 as a proof's old size (verify.go:23-44): to
		// any size, with an empty path and the empty tree's root as the old root, whatever
		// the new root; to size 0, with an empty path and two equal roots. The file, as
		// transparency-dev/merkle does, refuses consistency from size 0.
		Lax: map[string]string{
			"consistency_refusals: from size 0, empty, from the empty root":                              "verify.go:34-44: \"Anything is consistent with the empty tree\", any new root",
			"consistency_refusals: from size 0 to size 0":                                                "verify.go:23-33: equal sizes, an empty path and equal roots",
			"consistency_refusals: tree_size_1 above tree_size_2, with an empty path, one root for both": "verify.go:21-96 never checks oldSize <= newSize: 4 to 3 takes the empty path its shifted sizes ask for (:51-61) and the old root as the new",
		},
	})
	if len(errs) == 0 {
		summary += fmt.Sprintf("; trees merkle.Tree cannot hold (a repeated leaf hash), built with sigsum's hash functions: %d roots, %d inclusion and %d consistency proofs",
			rep.roots, rep.inclusion, rep.consistency)
	}
	return summary, errs
}

// leafHashes hashes leaf data with merkle.HashLeafNode.
func leafHashes(leaves [][]byte) []crypto.Hash {
	out := make([]crypto.Hash, len(leaves))
	for i, d := range leaves {
		out[i] = merkle.HashLeafNode(d)
	}
	return out
}

// sigsumTree is the merkle.Tree over the leaf hashes, or nil if one repeats.
func sigsumTree(hashes []crypto.Hash) *merkle.Tree {
	if firstDuplicate(hashes) >= 0 {
		return nil
	}
	t := merkle.NewTree()
	for i := range hashes {
		t.AddLeafHash(&hashes[i])
	}
	return &t
}

func oursRoot(leaves [][]byte, rep *repeatedLeafUse) ([]byte, error) {
	hashes := leafHashes(leaves)
	if t := sigsumTree(hashes); t != nil {
		root := t.GetRootHash()
		return root[:], nil
	}
	rep.roots++
	root := sigsumMTH(hashes)
	if err := merkle.VerifyInclusionTail(slices.Clone(hashes), 0, &root, sigsumPath(0, hashes)); err != nil {
		return nil, fmt.Errorf("merkle.VerifyInclusionTail over all %d leaves: %v", len(hashes), err)
	}
	return root[:], nil
}

func oursInclusion(leaves [][]byte, index uint64, rep *repeatedLeafUse) ([][]byte, error) {
	hashes := leafHashes(leaves)
	size := uint64(len(hashes))
	if t := sigsumTree(hashes); t != nil {
		p, err := t.ProveInclusion(index, size)
		return ours.Bytes(p), err
	}
	rep.inclusion++
	if index >= size {
		return nil, fmt.Errorf("index %d, size %d", index, size)
	}
	return ours.Bytes(sigsumPath(int(index), hashes)), nil
}

func oursConsistency(leaves [][]byte, size1 uint64, rep *repeatedLeafUse) ([][]byte, error) {
	hashes := leafHashes(leaves)
	size2 := uint64(len(hashes))
	if t := sigsumTree(hashes); t != nil {
		p, err := t.ProveConsistency(size1, size2)
		return ours.Bytes(p), err
	}
	rep.consistency++
	if size1 == 0 || size1 > size2 {
		return nil, fmt.Errorf("size1 %d, size2 %d", size1, size2)
	}
	return ours.Bytes(sigsumProof(int(size1), hashes)), nil
}

func oursVerifyInclusion(leafHash []byte, index, size uint64, path [][]byte, root []byte) error {
	leaf, err := hashOf(leafHash)
	if err != nil {
		return fmt.Errorf("leaf hash: %w", err)
	}
	r, err := hashOf(root)
	if err != nil {
		return fmt.Errorf("root: %w", err)
	}
	nodes, err := hashesOf(path)
	if err != nil {
		return err
	}
	return noPanic(func() error { return merkle.VerifyInclusion(&leaf, index, size, &r, nodes) })
}

func oursVerifyConsistency(size1, size2 uint64, path [][]byte, root1, root2 []byte) error {
	r1, err := hashOf(root1)
	if err != nil {
		return fmt.Errorf("old root: %w", err)
	}
	r2, err := hashOf(root2)
	if err != nil {
		return fmt.Errorf("new root: %w", err)
	}
	nodes, err := hashesOf(path)
	if err != nil {
		return err
	}
	return noPanic(func() error { return merkle.VerifyConsistency(size1, size2, &r1, &r2, nodes) })
}

// hashOf is b as a crypto.Hash, read by sigsum's own parser, which refuses any length
// but 32 bytes.
func hashOf(b []byte) (crypto.Hash, error) {
	return crypto.HashFromHex(hex.EncodeToString(b))
}

func hashesOf(path [][]byte) ([]crypto.Hash, error) {
	out := make([]crypto.Hash, len(path))
	for i, b := range path {
		h, err := hashOf(b)
		if err != nil {
			return nil, fmt.Errorf("node %d: %w", i, err)
		}
		out[i] = h
	}
	return out, nil
}
