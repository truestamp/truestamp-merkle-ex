// Copyright (c) 2025-2026 Truestamp, Inc.
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause
//
// Quotes error texts from golang.org/x/mod@v0.41.0 (BSD-3-Clause, Copyright 2009
// The Go Authors), sumdb/tlog/tlog.go: "tlog: invalid inputs in CheckRecord" (:404),
// "tlog: invalid inputs in CheckTree" (:550) and "invalid transparency proof"
// (errProofFailed, :398, returned at :413, :429, :435, :559, :576, :581 and :587). The
// upstream license is vendored as LICENSE-golang-x-mod; see NOTICE.

package main

// The -ours mode: truestamp_merkle's own known answers (vectors/merkle.json) checked
// with golang.org/x/mod/sumdb/tlog, through interop/go/ours. Leaf hashes are
// tlog.RecordHash; roots are tlog.TreeHash over the stored hashes tlog.StoredHashes
// writes for the leaf data; proofs are tlog.ProveRecord and tlog.ProveTree over those
// stored hashes, and are verified with tlog.CheckRecord and tlog.CheckTree. TreeHash(0)
// is tlog's emptyHash, SHA-256 of nothing (tlog.go:237-253), the RFC's empty root.
//
// tlog has no node IDs, but every proof reads its perfect subtrees through
// HashReader.ReadHashes, by stored hash index (tlog.go:107-132). Those reads are not
// handed to the checker as subtrees, whose order must be the file's: tlog asks for them
// in increasing stored hash index (tlog_test.go:20-28 requires it), where the file
// lists them path node by path node, bottom to top, and a node's parts right to left.
// readsCheck below confirms, case by case, that the reads are the file's subtrees.
//
// Two things tlog cannot be asked. Its sizes and indexes are int64, and maxpow2
// (tlog.go:70-78) never returns for an argument above 2^62, so Impl.MaxSize is 2^62 and
// the adapter still refuses, rather than make, any call that would not return. And
// tlog.Hash is [HashSize]byte (tlog.go:21-25): a leaf hash, node or root of any other
// length cannot be passed at all, so the adapter returns ours.Unaskable for it and the
// checker skips the case: such a refusal is tlog.Hash's type, not CheckRecord's or
// CheckTree's.

import (
	"fmt"
	"math"
	"slices"

	"github.com/truestamp/truestamp-merkle-ex/interop/go/ours"
	"golang.org/x/mod/sumdb/tlog"
)

func checkOurs(path string) (string, []string) {
	summary, errs := ours.Check(path, ours.Impl{
		LeafHash: func(data []byte) []byte {
			h := tlog.RecordHash(data)
			return h[:]
		},
		Root:              oursRoot,
		InclusionProof:    oursInclusionProof,
		ConsistencyProof:  oursConsistencyProof,
		VerifyInclusion:   oursVerifyInclusion,
		VerifyConsistency: oursVerifyConsistency,
		MaxSize:           tlogMaxTreeSize,
		PastMax:           15,
		Reasons: map[string][]string{
			"inclusion:index_out_of_range":  {"tlog: invalid inputs in CheckRecord"},
			"inclusion:wrong_path_length":   {"invalid transparency proof"},
			"consistency:size_out_of_range": {"tlog: invalid inputs in CheckTree"},
			"consistency:wrong_path_length": {"invalid transparency proof"},
			"consistency:old_root_mismatch": {"invalid transparency proof"},
		},
		Skipped: map[string]string{
			"consistency_refusals: equal sizes, an empty path and an old root of 31 bytes": "tlog.Hash is [32]byte",
			"inclusion_refusals: the path length is checked before a node's length":        "tlog.Hash is [32]byte",
			"consistency_refusals: the path length is checked before a node's length":      "tlog.Hash is [32]byte",
			"consistency_refusals: a node's length is checked before the old root":         "tlog.Hash is [32]byte",
			// Hashes that are not 32 bytes, which tlog.Hash cannot hold.
			"inclusion_refusals: a leaf hash of 31 bytes":   "tlog.Hash is [32]byte",
			"inclusion_refusals: a leaf hash of 33 bytes":   "tlog.Hash is [32]byte",
			"inclusion_refusals: a node of 31 bytes":        "tlog.Hash is [32]byte",
			"inclusion_refusals: a node of 33 bytes":        "tlog.Hash is [32]byte",
			"inclusion_refusals: a node of 64 bytes":        "tlog.Hash is [32]byte",
			"inclusion_refusals: an empty node":             "tlog.Hash is [32]byte",
			"consistency_refusals: an old root of 31 bytes": "tlog.Hash is [32]byte",
			"consistency_refusals: a node of 31 bytes":      "tlog.Hash is [32]byte",
		},
	})
	if len(errs) > 0 {
		return "", errs
	}
	reads, err := readsCheck(path)
	if err != nil {
		return "", []string{err.Error()}
	}
	return summary + "; " + reads, nil
}

// int64s converts sizes and indexes for tlog. With Impl.MaxSize every size fits, and an
// index past it is past the size; the error is for a case that would break that.
func int64s(ns ...uint64) ([]int64, error) {
	out := make([]int64, len(ns))
	for i, n := range ns {
		if n > math.MaxInt64 {
			return nil, fmt.Errorf("%d does not fit tlog's int64", n)
		}
		out[i] = int64(n)
	}
	return out, nil
}

// treeReturns reports whether tlog.CheckTree(p, t, th, n, h) returns: it answers at once
// for sizes out of range, for t == n and for an empty path, and otherwise needs t <= 2^62
// (runTreeProof, tlog.go:566-605, calls maxpow2(t) first).
func treeReturns(t, n int64, pathLen int) bool {
	return t <= tlogMaxTreeSize || t < 1 || n < 1 || n > t || n == t || pathLen == 0
}

// stored is the stored hashes tlog.StoredHashes writes for the leaf data, in order.
func stored(leaves [][]byte) (storage, error) {
	if uint64(len(leaves)) > tlogMaxTreeSize {
		return nil, fmt.Errorf("%d leaves: past tlog's 2^62", len(leaves))
	}
	return fromLeafData(leaves)
}

func oursRoot(leaves [][]byte) ([]byte, error) {
	s, err := stored(leaves)
	if err != nil {
		return nil, err
	}
	h, err := tlog.TreeHash(int64(len(leaves)), s)
	return h[:], err
}

func oursInclusionProof(leaves [][]byte, index uint64) ([][]byte, error) {
	s, err := stored(leaves)
	if err != nil {
		return nil, err
	}
	n, err := int64s(index)
	if err != nil {
		return nil, err
	}
	p, err := tlog.ProveRecord(int64(len(leaves)), n[0], s)
	return ours.Bytes(p), err
}

func oursConsistencyProof(leaves [][]byte, size1 uint64) ([][]byte, error) {
	s, err := stored(leaves)
	if err != nil {
		return nil, err
	}
	n, err := int64s(size1)
	if err != nil {
		return nil, err
	}
	p, err := tlog.ProveTree(int64(len(leaves)), n[0], s)
	return ours.Bytes(p), err
}

func oursVerifyInclusion(leafHash []byte, index, size uint64, path [][]byte, root []byte) error {
	leaf, err := ours.Fixed[tlog.Hash]("the leaf hash", leafHash)
	if err != nil {
		return err
	}
	p, err := ours.FixedList[tlog.Hash](path)
	if err != nil {
		return err
	}
	r, err := ours.Fixed[tlog.Hash]("the root", root)
	if err != nil {
		return err
	}
	n, err := int64s(index, size)
	if err != nil {
		return err
	}
	if !tlogReturns(n[1], n[0], len(p)) {
		return fmt.Errorf("tree size %d: tlog.CheckRecord does not return past 2^62", size)
	}
	return tlog.CheckRecord(p, n[1], r, n[0], leaf)
}

func oursVerifyConsistency(size1, size2 uint64, path [][]byte, root1, root2 []byte) error {
	old, err := ours.Fixed[tlog.Hash]("the old root", root1)
	if err != nil {
		return err
	}
	p, err := ours.FixedList[tlog.Hash](path)
	if err != nil {
		return err
	}
	r, err := ours.Fixed[tlog.Hash]("the new root", root2)
	if err != nil {
		return err
	}
	n, err := int64s(size1, size2)
	if err != nil {
		return err
	}
	if !treeReturns(n[1], n[0], len(p)) {
		return fmt.Errorf("tree size %d: tlog.CheckTree does not return past 2^62", size2)
	}
	return tlog.CheckTree(p, n[1], r, n[0], old)
}

// readsRecorder is a tlog.HashReader that records the stored hash indexes a proof reads
// and returns zero hashes for them.
type readsRecorder struct{ read []int64 }

func (r *readsRecorder) ReadHashes(ix []int64) ([]tlog.Hash, error) {
	r.read = append(r.read, ix...)
	return make([]tlog.Hash, len(ix)), nil
}

// reads is the perfect subtrees prove reads, as [level, index], in tlog's order.
func reads(prove func(tlog.HashReader) error) ([]ours.Subtree, error) {
	r := &readsRecorder{}
	if err := prove(r); err != nil {
		return nil, err
	}
	out := make([]ours.Subtree, len(r.read))
	for i, x := range r.read {
		level, n := tlog.SplitStoredHashIndex(x)
		out[i] = ours.Subtree{uint64(level), uint64(n)}
	}
	return out, nil
}

// readsCheck requires the subtrees each of the file's tree proofs reads through
// tlog.ProveRecord and tlog.ProveTree to be the proof's subtrees in the file, in some
// order, and counts the proofs where the order differs.
func readsCheck(path string) (string, error) {
	f, err := ours.Load(path)
	if err != nil {
		return "", err
	}
	same, reordered := 0, 0
	compare := func(what string, got, want []ours.Subtree) error {
		if slices.Equal(got, want) {
			same++
			return nil
		}
		g, w := slices.Clone(got), slices.Clone(want)
		less := func(a, b ours.Subtree) int {
			if a[0] != b[0] {
				return int(a[0]) - int(b[0])
			}
			return int(a[1]) - int(b[1])
		}
		slices.SortFunc(g, less)
		slices.SortFunc(w, less)
		if !slices.Equal(g, w) {
			return fmt.Errorf("%s: tlog reads the subtrees %v, the file has %v", what, got, want)
		}
		reordered++
		return nil
	}
	for _, t := range f.Trees {
		for _, c := range t.Inclusion {
			what := fmt.Sprintf("tree %s inclusion %d of %d", t.Name, c.LeafIndex, c.TreeSize)
			got, err := reads(func(r tlog.HashReader) error {
				_, err := tlog.ProveRecord(int64(c.TreeSize), int64(c.LeafIndex), r)
				return err
			})
			if err != nil {
				return "", fmt.Errorf("%s: %v", what, err)
			}
			if err := compare(what, got, c.Subtrees); err != nil {
				return "", err
			}
		}
		for _, c := range t.Consistency {
			what := fmt.Sprintf("tree %s consistency %d to %d", t.Name, c.TreeSize1, c.TreeSize2)
			got, err := reads(func(r tlog.HashReader) error {
				_, err := tlog.ProveTree(int64(c.TreeSize2), int64(c.TreeSize1), r)
				return err
			})
			if err != nil {
				return "", fmt.Errorf("%s: %v", what, err)
			}
			if err := compare(what, got, c.Subtrees); err != nil {
				return "", err
			}
		}
	}
	return fmt.Sprintf("the subtrees tlog reads for the %d tree proofs are the file's, %d in the file's order and %d in tlog's increasing stored-hash order", same+reordered, same, reordered), nil
}
