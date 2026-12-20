// Copyright (c) 2025-2026 Truestamp, Inc.
// SPDX-License-Identifier: Apache-2.0
//
// Contains material from github.com/codenotary/merkletree@v0.1.2: the comments
// below quote a short code fragment of tree.go (line 214) and cite tree.go by line,
// Copyright 2019-2020 vChain, Inc., licensed under the Apache License, Version 2.0
// (LICENSE-codenotary-merkletree; see NOTICE).

package main

// The -ours mode: truestamp_merkle's own known answers (vectors/merkle.json)
// checked with github.com/codenotary/merkletree, through interop/go/ours.
//
// Every function the module has is asked, two ways where it has two: roots from
// MTH and from Append and Root on a store, which must agree; inclusion proofs from
// InclusionProof on a store and from MPath, which must agree; consistency proofs
// from ConsistencyProof on a store and from MProof, which must agree; and
// Path.VerifyInclusion and Path.VerifyConsistency.
//
// The module counts a tree by the index of its last leaf, at = size - 1, and holds
// hashes as [32]byte, so it cannot be given a tree of size 0 or a hash of another
// length. This adapter reports those cases as ours.Unaskable, so the checker skips them
// and the pins below name them. Its verifiers return a bool, so a refusal carries no
// reason.
//
// Path.VerifyInclusion (tree.go:192-215) does not check the path's length: it
// ends on `at == i && h == root`, and once i reaches at every further node is
// hashed in from the left. So it accepts a path with nodes after the root's, when
// the root given is the one those nodes reach, and the single node of a one-leaf
// tree the same way. Both are pinned below.

import (
	"errors"
	"fmt"
	"slices"

	cn "github.com/codenotary/merkletree"
	"github.com/truestamp/truestamp-merkle-ex/interop/go/ours"
)

func checkOurs(path string) (string, []string) {
	return ours.Check(path, ours.Impl{
		LeafHash: func(d []byte) []byte {
			h := cn.LeafHash(d)
			return h[:]
		},
		Root:             oursRoot,
		InclusionProof:   oursInclusion,
		ConsistencyProof: oursConsistency,
		VerifyInclusion: func(leafHash []byte, index, size uint64, path [][]byte, root []byte) error {
			leaf, err1 := ours.Fixed[h32]("the leaf hash", leafHash)
			r, err2 := ours.Fixed[h32]("the root", root)
			p, err3 := ours.FixedList[h32](path)
			if err := errors.Join(err1, err2, err3, sizeZero(size)); err != nil {
				return err
			}
			if !cn.Path(p).VerifyInclusion(size-1, index, r, leaf) {
				return errors.New("Path.VerifyInclusion returned false")
			}
			return nil
		},
		VerifyConsistency: func(size1, size2 uint64, path [][]byte, root1, root2 []byte) error {
			r1, err1 := ours.Fixed[h32]("the old root", root1)
			r2, err2 := ours.Fixed[h32]("the new root", root2)
			p, err3 := ours.FixedList[h32](path)
			if err := errors.Join(err1, err2, err3, sizeZero(size1), sizeZero(size2)); err != nil {
				return err
			}
			if !cn.Path(p).VerifyConsistency(size2-1, size1-1, r2, r1) {
				return errors.New("Path.VerifyConsistency returned false")
			}
			return nil
		},
		// Values merkletree's [32]byte hashes and at = size - 1 cannot hold.
		Skipped: map[string]string{
			"consistency_refusals: equal sizes, an empty path and an old root of 31 bytes": "[32]byte",
			"inclusion_refusals: the path length is checked before a node's length":        "[32]byte",
			"consistency_refusals: the path length is checked before a node's length":      "[32]byte",
			"consistency_refusals: a node's length is checked before the old root":         "[32]byte",
			"inclusion_refusals: tree_size 0":                                              "at = size - 1 has no size 0",
			"inclusion_refusals: a leaf hash of 31 bytes":                                  "[32]byte",
			"inclusion_refusals: a leaf hash of 33 bytes":                                  "[32]byte",
			"inclusion_refusals: a node of 31 bytes":                                       "[32]byte",
			"inclusion_refusals: a node of 33 bytes":                                       "[32]byte",
			"inclusion_refusals: a node of 64 bytes":                                       "[32]byte",
			"inclusion_refusals: an empty node":                                            "[32]byte",
			"consistency_refusals: an old root of 31 bytes":                                "[32]byte",
			"consistency_refusals: a node of 31 bytes":                                     "[32]byte",
			"consistency_refusals: from size 0 to size 0":                                  "at = size - 1 has no size 0",
			"consistency_refusals: from size 0, empty, from the empty root":                "at = size - 1 has no size 0",
			"consistency_refusals: the sizes are checked before the path length":           "at = size - 1 has no size 0",
		},
		Lax: map[string]string{
			"inclusion_refusals: one node extra":                          "no length check: the node after the root's is hashed in from the left (tree.go:199-214)",
			"inclusion_refusals: 65 nodes for index 0 of 2^64 - 1 leaves": "no length check: the node after the root's is hashed in from the left (tree.go:199-214)",
			"inclusion_refusals: a node for one leaf":                     "no length check: with at = i = 0 the node is hashed in from the left (tree.go:194-214)",
		},
	})
}

// sizeZero says why a tree of size 0 cannot be given to the module, which names a
// tree by the index of its last leaf.
func sizeZero(size uint64) error {
	if size == 0 {
		return ours.Unaskable("merkletree names a tree by at = size - 1, which size 0 does not have")
	}
	return nil
}

func store(leaves [][]byte) cn.Storer {
	s := cn.NewMemStore()
	for _, l := range leaves {
		cn.Append(s, l)
	}
	return s
}

// oursRoot is MTH, which must equal Root of a store built with Append.
func oursRoot(leaves [][]byte) ([]byte, error) {
	mth, root := cn.MTH(leaves), cn.Root(store(leaves))
	if mth != root {
		return nil, fmt.Errorf("MTH %x, Append and Root %x", mth, root)
	}
	return mth[:], nil
}

// oursInclusion is InclusionProof on a store, which must equal MPath.
func oursInclusion(leaves [][]byte, index uint64) ([][]byte, error) {
	size := uint64(len(leaves))
	p := cn.InclusionProof(store(leaves), size-1, index)
	if m := cn.MPath(index, leaves); !slices.Equal(p, m) {
		return nil, fmt.Errorf("InclusionProof %x, MPath %x", p, m)
	}
	return p.ToSlice(), nil
}

// oursConsistency is ConsistencyProof on a store, which must equal MProof. Both
// give nothing for equal sizes, which is the RFC's empty proof.
func oursConsistency(leaves [][]byte, size1 uint64) ([][]byte, error) {
	size2 := uint64(len(leaves))
	if size1 == 0 {
		return nil, sizeZero(size1)
	}
	p := cn.ConsistencyProof(store(leaves), size2-1, size1-1)
	if m := cn.MProof(size1, leaves); !slices.Equal(p, m) {
		return nil, fmt.Errorf("ConsistencyProof %x, MProof %x", p, m)
	}
	return p.ToSlice(), nil
}
