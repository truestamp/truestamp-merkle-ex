// Copyright (c) 2025-2026 Truestamp, Inc.
// SPDX-License-Identifier: Apache-2.0

package ours

// An RFC 9162 section 2.1 reference, written from the RFC text for this repository
// and sharing no code with any implementation under test. The programs use it to
// judge an implementation's values and verdicts, and Walk, its verification loops'
// bookkeeping without the hashing, to measure a path's shape; the checker uses the
// roots those loops reach with their checks left out, at the end of this file.

import (
	"bytes"
	"crypto/sha256"
)

// Reference is RFC 9162 section 2.1 over the hash functions it is given: Leaf is
// MTH({d(0)}) = HASH(0x00 || d(0)), Node is HASH(0x01 || left || right) and Empty is
// MTH({}) = HASH().
type Reference struct {
	Leaf  func(data []byte) []byte
	Node  func(left, right []byte) []byte
	Empty func() []byte
}

// RFC9162 is the reference over SHA-256.
var RFC9162 = Reference{Leaf: rfcLeafHash, Node: rfcNodeHash, Empty: rfcEmptyRoot}

func rfcLeafHash(data []byte) []byte {
	h := sha256.Sum256(append([]byte{0x00}, data...))
	return h[:]
}

func rfcNodeHash(left, right []byte) []byte {
	b := make([]byte, 0, 1+len(left)+len(right))
	b = append(append(append(b, 0x01), left...), right...)
	h := sha256.Sum256(b)
	return h[:]
}

func rfcEmptyRoot() []byte {
	h := sha256.Sum256(nil)
	return h[:]
}

// areHashes reports whether every value is 32 bytes long, as a SHA-256 hash is.
func areHashes(hs ...[]byte) bool {
	for _, h := range hs {
		if len(h) != sha256.Size {
			return false
		}
	}
	return true
}

// Split is k, the largest power of two smaller than n, for n >= 2 (section 2.1.1).
// It is 1 for smaller n.
func Split(n uint64) uint64 {
	k := uint64(1)
	for n > 2 && k < n-k {
		k <<= 1
	}
	return k
}

// RFCTree is the tree over a list of leaf hashes, holding the hash of every perfect
// subtree: Level(k)[i] is MTH of the 2^k leaves from i * 2^k.
type RFCTree struct {
	ref    Reference
	levels [][][]byte
}

// Tree hashes every perfect subtree of the leaves.
func (r Reference) Tree(leafHashes [][]byte) *RFCTree {
	t := &RFCTree{ref: r, levels: [][][]byte{leafHashes}}
	for row := leafHashes; len(row) >= 2; {
		next := make([][]byte, len(row)/2)
		for i := range next {
			next[i] = r.Node(row[2*i], row[2*i+1])
		}
		t.levels = append(t.levels, next)
		row = next
	}
	return t
}

// Levels is the number of levels, from the leaves up to the largest perfect subtree.
func (t *RFCTree) Levels() int { return len(t.levels) }

// Level is the hashes of the perfect subtrees of 2^k leaves, in order.
func (t *RFCTree) Level(k int) [][]byte { return t.levels[k] }

// MTH is MTH(D[lo:hi]) (section 2.1.1).
func (t *RFCTree) MTH(lo, hi uint64) []byte {
	n := hi - lo
	switch {
	case n == 0:
		return t.ref.Empty()
	case n&(n-1) == 0 && lo%n == 0:
		k := 0
		for 1<<k < n {
			k++
		}
		return t.levels[k][lo/n]
	}
	k := Split(n)
	return t.ref.Node(t.MTH(lo, lo+k), t.MTH(lo+k, hi))
}

// Path is PATH(m, D[0:n]), bottom to top (section 2.1.3.1).
func (t *RFCTree) Path(m, n uint64) [][]byte { return t.path(m, 0, n) }

func (t *RFCTree) path(m, lo, hi uint64) [][]byte {
	n := hi - lo
	if n <= 1 {
		return [][]byte{}
	}
	k := Split(n)
	if m < k {
		return append(t.path(m, lo, lo+k), t.MTH(lo+k, hi))
	}
	return append(t.path(m-k, lo+k, hi), t.MTH(lo, lo+k))
}

// Proof is PROOF(m, D[0:n]) = SUBPROOF(m, D[0:n], true), for 0 < m <= n, bottom to
// top (section 2.1.4.1).
func (t *RFCTree) Proof(m, n uint64) [][]byte { return t.subproof(m, 0, n, true) }

func (t *RFCTree) subproof(m, lo, hi uint64, b bool) [][]byte {
	n := hi - lo
	if m == n {
		if b {
			return [][]byte{}
		}
		return [][]byte{t.MTH(lo, hi)}
	}
	k := Split(n)
	if m <= k {
		return append(t.subproof(m, lo, lo+k, b), t.MTH(lo+k, hi))
	}
	return append(t.subproof(m-k, lo+k, hi, false), t.MTH(lo, lo+k))
}

// MTH, Path and Proof are the RFCTree's, over the whole list of leaf hashes.
func (r Reference) MTH(leafHashes [][]byte) []byte {
	return r.Tree(leafHashes).MTH(0, uint64(len(leafHashes)))
}

func (r Reference) Path(m uint64, leafHashes [][]byte) [][]byte {
	return r.Tree(leafHashes).Path(m, uint64(len(leafHashes)))
}

func (r Reference) Proof(m uint64, leafHashes [][]byte) [][]byte {
	return r.Tree(leafHashes).Proof(m, uint64(len(leafHashes)))
}

// Walk is the bookkeeping of the section 2.1.3.2 loop, with no hashing: FN and SN start
// at leaf_index and tree_size - 1 (step 2), and each node moves them up the tree (step
// 4). Section 2.1.4.2's loop (step 6) is the same, from the fn and sn of its steps 3
// and 4. Step 4a, which fails when a node is left and SN is 0, is the caller's to check.
type Walk struct{ FN, SN uint64 }

// Step takes one node (steps 4b and 4c). left is whether the node is folded in from the
// left, as HASH(0x01 || node || r), rather than from the right, as HASH(0x01 || r ||
// node).
func (w *Walk) Step() (left bool) {
	left = w.FN&1 == 1 || w.FN == w.SN
	if left {
		for w.FN&1 == 0 && w.FN != 0 {
			w.FN >>= 1
			w.SN >>= 1
		}
	}
	w.FN >>= 1
	w.SN >>= 1
	return left
}

// InclusionFold is section 2.1.3.2 steps 1 to 4: the root the path leads from the
// leaf hash, and sn after the last node. ok is false where step 1 or step 4a fails;
// for step 4a, root and sn are where the loop stopped.
func (r Reference) InclusionFold(leafHash []byte, index, size uint64, path [][]byte) (root []byte, sn uint64, ok bool) {
	if index >= size {
		return nil, 0, false
	}
	root, sn, rest := r.inclusionLoop(leafHash, Walk{index, size - 1}, path, true)
	return root, sn, rest == 0
}

// inclusionLoop is section 2.1.3.2 steps 2 to 4 from w. With stop it stops where step
// 4a fails, and rest is the number of nodes it did not fold; without, it folds them all.
func (r Reference) inclusionLoop(leafHash []byte, w Walk, path [][]byte, stop bool) (root []byte, sn uint64, rest int) {
	root = leafHash
	for i, p := range path {
		if stop && w.SN == 0 {
			return root, w.SN, len(path) - i
		}
		if w.Step() {
			root = r.Node(p, root)
		} else {
			root = r.Node(root, p)
		}
	}
	return root, w.SN, 0
}

// VerifyInclusion is section 2.1.3.2. It checks no hash's length.
func (r Reference) VerifyInclusion(leafHash []byte, index, size uint64, path [][]byte, root []byte) bool {
	got, sn, ok := r.InclusionFold(leafHash, index, size, path)
	return ok && sn == 0 && bytes.Equal(got, root)
}

// ConsistencyFold is section 2.1.4.2 steps 1 to 6 for 0 < size1 < size2, and step
// 7's sn = 0: the first and second roots the path leads to, and false where a step
// fails or the sizes are out of that range.
func (r Reference) ConsistencyFold(size1, size2 uint64, path [][]byte, root1 []byte) (fr, sr []byte, ok bool) {
	if size1 == 0 || size1 >= size2 || len(path) == 0 {
		return nil, nil, false
	}
	fr, sr, sn, rest := r.consistencyLoop(size1, size2, path, root1, true)
	if rest > 0 {
		return nil, nil, false
	}
	return fr, sr, sn == 0
}

// consistencyLoop is section 2.1.4.2 steps 2 to 6 for 0 < size1 < size2 and a path
// that is not empty once step 2 has put root1 first. With stop it stops where step 6a
// fails, and rest is the number of nodes it did not fold; without, it folds them all.
func (r Reference) consistencyLoop(size1, size2 uint64, path [][]byte, root1 []byte, stop bool) (fr, sr []byte, sn uint64, rest int) {
	if size1&(size1-1) == 0 {
		path = append([][]byte{root1}, path...)
	}
	w := Walk{size1 - 1, size2 - 1}
	for w.FN&1 == 1 {
		w.FN >>= 1
		w.SN >>= 1
	}
	fr, sr = path[0], path[0]
	for i, c := range path[1:] {
		if stop && w.SN == 0 {
			return fr, sr, w.SN, len(path) - 1 - i
		}
		if w.Step() {
			fr, sr = r.Node(c, fr), r.Node(c, sr)
		} else {
			sr = r.Node(sr, c)
		}
	}
	return fr, sr, w.SN, 0
}

// VerifyConsistency is section 2.1.4.2, which is for 0 < size1 < size2. The other
// sizes are held as section 2.1.4.1 defines PROOF, for 0 < size1 <= size2: size 0
// and size1 > size2 fail, and equal sizes take the empty proof and equal roots. It
// checks no hash's length.
func (r Reference) VerifyConsistency(size1, size2 uint64, path [][]byte, root1, root2 []byte) bool {
	if size1 != 0 && size1 == size2 {
		return len(path) == 0 && bytes.Equal(root1, root2)
	}
	fr, sr, ok := r.ConsistencyFold(size1, size2, path, root1)
	return ok && bytes.Equal(fr, root1) && bytes.Equal(sr, root2)
}

// VerifyInclusionHashes and VerifyConsistencyHashes are VerifyInclusion and
// VerifyConsistency over values that must be SHA-256 hashes: a leaf hash, node or root
// that is not 32 bytes fails.
func (r Reference) VerifyInclusionHashes(leafHash []byte, index, size uint64, path [][]byte, root []byte) bool {
	return areHashes(leafHash, root) && areHashes(path...) && r.VerifyInclusion(leafHash, index, size, path, root)
}

func (r Reference) VerifyConsistencyHashes(size1, size2 uint64, path [][]byte, root1, root2 []byte) bool {
	return areHashes(root1, root2) && areHashes(path...) && r.VerifyConsistency(size1, size2, path, root1, root2)
}

// VerifyInclusionInt64 is VerifyInclusion for an index and size held as int64: the
// RFC's are unsigned, so a negative one fails.
func (r Reference) VerifyInclusionInt64(leafHash []byte, index, size int64, path [][]byte, root []byte) bool {
	return index >= 0 && size >= 0 && r.VerifyInclusion(leafHash, uint64(index), uint64(size), path, root)
}

// IndexBitRoot folds the path by the index's bits alone (bit i set: node i is on the
// left), ignoring the tree size and the path's length: the classic unchecked chain.
func (r Reference) IndexBitRoot(leafHash []byte, index uint64, path [][]byte) []byte {
	root := leafHash
	for i, p := range path {
		if i < 64 && (index>>uint(i))&1 == 1 {
			root = r.Node(p, root)
		} else {
			root = r.Node(root, p)
		}
	}
	return root
}

// inclusionRoot is section 2.1.3.2 steps 2 to 4 with its checks left out (step 1's index
// test and step 5's sn = 0). With stopAtRoot it stops where step 4's sn = 0 test would
// fail, ignoring the nodes left over, and is nil for size 0: the root a verifier that
// never checks for nodes past the root reaches. Without, it folds every node: the root a
// verifier that trusted the path's length reaches.
func inclusionRoot(leafHash []byte, index, size uint64, path [][]byte, stopAtRoot bool) []byte {
	if size == 0 {
		if stopAtRoot {
			return nil
		}
		size = 1
	}
	root, _, _ := RFC9162.inclusionLoop(leafHash, Walk{index, size - 1}, path, stopAtRoot)
	return root
}

// consistencyRoot is section 2.1.4.2's second root for 0 < size1 < size2, with its
// checks left out: whether or not the first root matches oldRoot. With stopAtRoot it
// stops where step 6's sn = 0 test would fail, ignoring the nodes left over; without, it
// folds every node. nil where the loop has nothing to start from.
func consistencyRoot(size1, size2 uint64, oldRoot []byte, path [][]byte, stopAtRoot bool) []byte {
	if size1 == 0 || size1 >= size2 || len(path) == 0 && size1&(size1-1) != 0 {
		return nil
	}
	_, sr, _, _ := RFC9162.consistencyLoop(size1, size2, path, oldRoot, stopAtRoot)
	return sr
}
