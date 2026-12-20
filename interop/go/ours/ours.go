// Copyright (c) 2025-2026 Truestamp, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package ours checks truestamp_merkle's own known answers, vectors/merkle.json (which
// vectors/generate.exs writes from RFC 9162), with another implementation's functions.
// Each program in interop/go/ describes its implementation as an Impl and calls Check
// from its -ours mode.
//
// Everything in the file that any RFC 9162 implementation must agree with is asked of the
// implementation: every root of every prefix of every tree, every proof (generated, where
// the implementation generates them, and verified), every accepted proof up to size
// 2^64 - 1, and the refusals an RFC 9162 verifier must make. What is the library's alone
// is not: its binary proof form, its hash text codecs, the shape of its proof maps, and
// its cap on a path's length (the refusals named invalid_proof and path_too_long).
//
// A refusal is checked against several roots: the one the RFC's loop would reach with
// every check left out, the one it would reach ignoring the nodes left over once it
// reaches the root, the one a loop folding by the index's bits alone would reach,
// the old root and the empty root. A verifier that accepts any of them has not checked
// what the refusal is about.
//
// No Go API of []byte and uint64 can be asked a refusal whose leaf, root or node is a
// JSON number or null: Check counts those in its summary. What it pins is the
// implementation's own: how many cases are past the largest size its API takes
// (Impl.PastMax), the cases its Verify functions report Unaskable (Impl.Skipped), and
// the refusals it accepts (Impl.Lax).
//
// The package also holds what the programs share besides: their command line and
// result lines, and the regeneration of their fixture files (Main, ReadFixture, in
// main.go), and the RFC 9162 reference they judge an implementation by (RFC9162, in
// rfc.go).
package ours

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
)

// Impl is an implementation's functions. A nil function is a thing it does not do.
type Impl struct {
	// LeafHash is HASH(0x00 || data). Required.
	LeafHash func(data []byte) []byte

	// Root is the root of the tree over the leaf data, in order. Required.
	Root func(leaves [][]byte) ([]byte, error)

	// InclusionProof is the audit path of leaf index in the tree over leaves.
	InclusionProof func(leaves [][]byte, index uint64) ([][]byte, error)

	// ConsistencyProof is the proof from the tree over the first size1 leaves to the
	// tree over them all.
	ConsistencyProof func(leaves [][]byte, size1 uint64) ([][]byte, error)

	// InclusionSubtrees and ConsistencySubtrees are the perfect subtrees whose hashes
	// make up a proof, in the implementation's order.
	InclusionSubtrees   func(index, size uint64) ([]Subtree, error)
	ConsistencySubtrees func(size1, size2 uint64) ([]Subtree, error)

	// VerifyInclusion is nil when the proof shows leafHash at index in the tree of size
	// with root. Required.
	VerifyInclusion func(leafHash []byte, index, size uint64, path [][]byte, root []byte) error

	// VerifyInclusionData is VerifyInclusion for a leaf given by its data. Wherever the
	// file gives the leaf's data, Check asks both, and fails unless they agree.
	VerifyInclusionData func(data []byte, index, size uint64, path [][]byte, root []byte) error

	// VerifyConsistency is nil when the proof shows the tree of size1 with root1 is the
	// first size1 leaves of the tree of size2 with root2.
	VerifyConsistency func(size1, size2 uint64, path [][]byte, root1, root2 []byte) error

	// MaxSize is the largest tree size the implementation takes, if less than 2^64 - 1.
	// A case past it is not asked.
	MaxSize uint64

	// PastMax is how many of the file's cases are past MaxSize. Check fails unless
	// exactly this many are, so a MaxSize set too low cannot hide a case.
	PastMax int

	// Reasons maps "inclusion:<error>" or "consistency:<error>" to text, one of which the
	// implementation's error must contain when it refuses such a case. In a case about
	// the order of two checks, any text listed for a refusal of the same kind will do.
	Reasons map[string][]string

	// Skipped and Lax pin cases by name, with why: the ones its Verify functions report
	// Unaskable, and the refusals it accepts. Check fails unless the cases that come out
	// each way are exactly these.
	Skipped map[string]string
	Lax     map[string]string
}

// Unaskable is the error an Impl's VerifyInclusion or VerifyConsistency returns for an
// input its API cannot be given at all, such as a size or a hash its types cannot hold.
// Check skips the case, with the error's text as the reason; it is not counted as
// refused.
type Unaskable string

func (u Unaskable) Error() string { return string(u) }

// Fixed is b as the hash type H, or, for a value of another length, Unaskable: an API
// that takes an H cannot be given it.
func Fixed[H ~[32]byte](what string, b []byte) (H, error) {
	var h H
	if len(b) != len(h) {
		return h, Unaskable(fmt.Sprintf("%s is %d bytes, and %T holds %d", what, len(b), h, len(h)))
	}
	return H(b), nil
}

// FixedList is Fixed for each node of a path.
func FixedList[H ~[32]byte](path [][]byte) ([]H, error) {
	out := make([]H, len(path))
	for i, b := range path {
		h, err := Fixed[H](fmt.Sprintf("node %d", i), b)
		if err != nil {
			return nil, err
		}
		out[i] = h
	}
	return out, nil
}

// Bytes is a list of fixed-size hashes as [][]byte.
func Bytes[S ~[]H, H ~[32]byte](hs S) [][]byte {
	out := make([][]byte, len(hs))
	for i := range hs {
		out[i] = hs[i][:]
	}
	return out
}

// Hashes is Bytes the other way, for hashes known to be 32 bytes, such as those the
// RFC 9162 reference returns.
func Hashes[H ~[32]byte](bs [][]byte) []H {
	out := make([]H, len(bs))
	for i, b := range bs {
		out[i] = H(b)
	}
	return out
}

func unaskable(err error) (string, bool) {
	var u Unaskable
	if errors.As(err, &u) {
		return string(u), true
	}
	return "", false
}

// The refusals any RFC 9162 verifier must make, by section. The rest are the library's.
var applicable = map[string]bool{
	"inclusion:index_out_of_range":  true,
	"inclusion:wrong_path_length":   true,
	"inclusion:invalid_node":        true,
	"inclusion:invalid_leaf":        true,
	"consistency:size_out_of_range": true,
	"consistency:wrong_path_length": true,
	"consistency:invalid_node":      true,
	"consistency:invalid_root":      true,
	"consistency:old_root_mismatch": true,
}

type checker struct {
	impl    Impl
	max     uint64
	errs    []string
	skipped map[string]string
	lax     map[string]string

	leafHashes, trees, prefixRoots                        int
	inclusionVerified, inclusionGenerated, inclusionIDs   int
	consistencyVerified, consistencyGenerated, consistIDs int
	inclAccepts, consAccepts, fromData                    int
	inclRefused, consRefused, inclLibrary, consLibrary    int
	reasonsChecked, jsonTyped, pastMax                    int
}

func (c *checker) fail(format string, args ...any) {
	c.errs = append(c.errs, strings.ReplaceAll(fmt.Sprintf(format, args...), "\n", " "))
}

// guard runs one part of the check, turning a panic into a FAIL.
func (c *checker) guard(what string, fn func()) {
	defer func() {
		if r := recover(); r != nil {
			c.fail("%s: panic: %v", what, r)
		}
	}()
	fn()
}

func (c *checker) skip(name, why string) { c.skipped[name] = why }

// Check reads vectors/merkle.json at path and checks it with impl. It returns a summary
// for the OK line, and one line for each problem.
func Check(path string, impl Impl) (summary string, errs []string) {
	c := &checker{impl: impl, max: impl.MaxSize, skipped: map[string]string{}, lax: map[string]string{}}
	if c.max == 0 {
		c.max = math.MaxUint64
	}
	if impl.LeafHash == nil || impl.Root == nil || impl.VerifyInclusion == nil {
		return "", []string{"the Impl lacks LeafHash, Root or VerifyInclusion"}
	}
	f, err := Load(path)
	if err != nil {
		return "", []string{err.Error()}
	}

	c.guard("constants", func() { c.constants(f.Constants) })
	for _, t := range f.Trees {
		c.guard("tree "+t.Name, func() { c.tree(t) })
	}
	// Cases are named "<section>: <name>" from here on: names repeat across sections.
	for _, a := range f.InclusionAccepts {
		a.Name = "inclusion_accepts: " + a.Name
		c.guard(a.Name, func() { c.inclusionAccept(a) })
	}
	for _, a := range f.ConsistencyAccepts {
		a.Name = "consistency_accepts: " + a.Name
		c.guard(a.Name, func() { c.consistencyAccept(a) })
	}
	for _, r := range f.InclusionRefusals {
		r.Name = "inclusion_refusals: " + r.Name
		c.guard(r.Name, func() { c.inclusionRefusal(r) })
	}
	for _, r := range f.ConsistencyRefusals {
		r.Name = "consistency_refusals: " + r.Name
		c.guard(r.Name, func() { c.consistencyRefusal(r) })
	}
	if c.pastMax != impl.PastMax {
		c.fail("%d cases are past MaxSize %d, and the program pins %d", c.pastMax, c.max, impl.PastMax)
	}
	c.pinned("skipped", c.skipped, impl.Skipped)
	c.pinned("accepted refusals", c.lax, impl.Lax)

	return c.summary(f), c.errs
}

// pinned fails unless the cases that came out a way are exactly those the program pins.
func (c *checker) pinned(what string, got, want map[string]string) {
	for _, name := range sortedKeys(got) {
		if _, ok := want[name]; !ok {
			c.fail("%s: %q (%s) is not pinned", what, name, got[name])
		}
	}
	for _, name := range sortedKeys(want) {
		if _, ok := got[name]; !ok {
			c.fail("%s: %q is pinned but did not come out that way", what, name)
		}
	}
}

func (c *checker) constants(k Constants) {
	if want := sha256.Sum256(nil); !bytes.Equal(k.EmptyRoot, want[:]) {
		c.fail("constants.empty_root %x is not SHA-256 of nothing", k.EmptyRoot)
	}
	if k.MaxTreeSize != math.MaxUint64 || k.MaxInclusionPath != 64 || k.MaxConsistencyPath != 65 {
		c.fail("constants: max_tree_size %d, max_inclusion_path %d, max_consistency_path %d",
			k.MaxTreeSize, k.MaxInclusionPath, k.MaxConsistencyPath)
	}
	if root, err := c.impl.Root(nil); err != nil || !bytes.Equal(root, k.EmptyRoot) {
		c.fail("constants.empty_root: the implementation's root of no leaves is %x (%v)", root, err)
	}
}

func (c *checker) tree(t Tree) {
	leaves := make([][]byte, len(t.LeafDataHex))
	for i, d := range t.LeafDataHex {
		leaves[i] = d
		if got, want := c.impl.LeafHash(d), rfcLeafHash(d); !bytes.Equal(got, want) {
			c.fail("tree %s leaf %d: leaf hash %x, the RFC's %x", t.Name, i, got, want)
		}
		c.leafHashes++
	}
	c.trees++

	for size, want := range t.PrefixRoots {
		got, err := c.impl.Root(leaves[:size])
		if err != nil || !bytes.Equal(got, want) {
			c.fail("tree %s: root of %d leaves %x (%v), want %x", t.Name, size, got, err, []byte(want))
			continue
		}
		c.prefixRoots++
	}

	for _, p := range t.Inclusion {
		what := fmt.Sprintf("tree %s inclusion %d of %d", t.Name, p.LeafIndex, p.TreeSize)
		root := t.PrefixRoots[p.TreeSize]
		path := hashes(p.InclusionPath)
		if err := c.verifyInclusion(what, leaves[p.LeafIndex], c.impl.LeafHash(leaves[p.LeafIndex]), p.LeafIndex, p.TreeSize, path, root); err != nil {
			c.fail("%s: refused: %v", what, err)
		} else {
			c.inclusionVerified++
		}
		if c.impl.InclusionProof != nil {
			got, err := c.impl.InclusionProof(leaves[:p.TreeSize], p.LeafIndex)
			if err != nil || !slices.EqualFunc(got, path, bytes.Equal) {
				c.fail("%s: generated %s (%v), want %s", what, show(got), err, show(path))
			} else {
				c.inclusionGenerated++
			}
		}
		if c.impl.InclusionSubtrees != nil {
			got, err := c.impl.InclusionSubtrees(p.LeafIndex, p.TreeSize)
			if err != nil || !slices.Equal(got, p.Subtrees) {
				c.fail("%s: subtrees %v (%v), want %v", what, got, err, p.Subtrees)
			} else {
				c.inclusionIDs++
			}
		}
	}

	for _, p := range t.Consistency {
		what := fmt.Sprintf("tree %s consistency %d to %d", t.Name, p.TreeSize1, p.TreeSize2)
		path := hashes(p.ConsistencyPath)
		if c.impl.VerifyConsistency != nil {
			old, new := t.PrefixRoots[p.TreeSize1], t.PrefixRoots[p.TreeSize2]
			if err := c.impl.VerifyConsistency(p.TreeSize1, p.TreeSize2, path, old, new); err != nil {
				c.fail("%s: refused: %v", what, err)
			} else {
				c.consistencyVerified++
			}
		}
		if c.impl.ConsistencyProof != nil {
			got, err := c.impl.ConsistencyProof(leaves[:p.TreeSize2], p.TreeSize1)
			if err != nil || !slices.EqualFunc(got, path, bytes.Equal) {
				c.fail("%s: generated %s (%v), want %s", what, show(got), err, show(path))
			} else {
				c.consistencyGenerated++
			}
		}
		if c.impl.ConsistencySubtrees != nil {
			got, err := c.impl.ConsistencySubtrees(p.TreeSize1, p.TreeSize2)
			if err != nil || !slices.Equal(got, p.Subtrees) {
				c.fail("%s: subtrees %v (%v), want %v", what, got, err, p.Subtrees)
			} else {
				c.consistIDs++
			}
		}
	}
}

func (c *checker) inclusionAccept(a InclusionAccept) {
	if a.Proof.TreeSize > c.max {
		c.pastMax++
		return
	}
	p := a.Proof
	if err := c.verifyInclusion(a.Name, a.Leaf.DataHex, c.impl.LeafHash(a.Leaf.DataHex), p.LeafIndex, p.TreeSize, hashes(p.InclusionPath), a.Root); err != nil {
		if why, ok := unaskable(err); ok {
			c.skip(a.Name, why)
			return
		}
		c.fail("%s: refused: %v", a.Name, err)
		return
	}
	c.inclAccepts++
}

// verifyInclusion is VerifyInclusion's verdict. Given the leaf's data (data is nil when
// the case gives only a leaf hash), VerifyInclusionData must agree with it.
func (c *checker) verifyInclusion(what string, data, leafHash []byte, index, size uint64, path [][]byte, root []byte) error {
	err := c.impl.VerifyInclusion(leafHash, index, size, path, root)
	if _, skip := unaskable(err); skip || data == nil || c.impl.VerifyInclusionData == nil {
		return err
	}
	if errData := c.impl.VerifyInclusionData(data, index, size, path, root); (errData == nil) != (err == nil) {
		c.fail("%s: VerifyInclusion (%v) and VerifyInclusionData (%v) disagree", what, err, errData)
	} else {
		c.fromData++
	}
	return err
}

func (c *checker) consistencyAccept(a ConsistencyAccept) {
	if c.impl.VerifyConsistency == nil {
		return
	}
	if a.Proof.TreeSize2 > c.max {
		c.pastMax++
		return
	}
	p := a.Proof
	if err := c.impl.VerifyConsistency(p.TreeSize1, p.TreeSize2, hashes(p.ConsistencyPath), a.OldRoot, a.NewRoot); err != nil {
		if why, ok := unaskable(err); ok {
			c.skip(a.Name, why)
			return
		}
		c.fail("%s: refused: %v", a.Name, err)
		return
	}
	c.consAccepts++
}

func (c *checker) inclusionRefusal(r Refusal) {
	key := "inclusion:" + r.Error
	if !applicable[key] {
		c.inclLibrary++
		return
	}
	data, leafHash, okLeaf := refusalLeaf(r.Leaf)
	n, path, okProof := refusalProof(r.Proof, []string{"leaf_index", "tree_size"}, "inclusion_path")
	switch {
	case !okLeaf || !okProof:
		c.jsonTyped++
		return
	case n[1] > c.max:
		c.pastMax++
		return
	}
	if leafHash == nil {
		leafHash = c.impl.LeafHash(data)
	}
	index, size := n[0], n[1]
	candidates := [][]byte{inclusionRoot(leafHash, index, size, path, false), RFC9162.IndexBitRoot(leafHash, index, path), rfcEmptyRoot()}
	if pr := inclusionRoot(leafHash, index, size, path, true); pr != nil {
		candidates = append(candidates, pr)
	}
	if c.refuse(r, key, candidates, func(root []byte) error {
		return c.verifyInclusion(r.Name, data, leafHash, index, size, path, root)
	}) {
		c.inclRefused++
	}
}

func (c *checker) consistencyRefusal(r Refusal) {
	key := "consistency:" + r.Error
	switch {
	case c.impl.VerifyConsistency == nil:
		return
	case !applicable[key]:
		c.consLibrary++
		return
	}
	old, okRoot := hexString(r.OldRoot)
	n, path, okProof := refusalProof(r.Proof, []string{"tree_size_1", "tree_size_2"}, "consistency_path")
	switch {
	case !okRoot || !okProof:
		c.jsonTyped++
		return
	case n[1] > c.max || n[0] > c.max:
		c.pastMax++
		return
	}
	size1, size2 := n[0], n[1]
	candidates := [][]byte{old, rfcEmptyRoot()}
	if sr := consistencyRoot(size1, size2, old, path, false); sr != nil {
		candidates = append(candidates, sr)
	}
	if pr := consistencyRoot(size1, size2, old, path, true); pr != nil {
		candidates = append(candidates, pr)
	}
	if c.refuse(r, key, candidates, func(root []byte) error {
		return c.impl.VerifyConsistency(size1, size2, path, old, root)
	}) {
		c.consRefused++
	}
}

// refuse asks the implementation to verify the refused input against every candidate
// root. Accepting any makes the case lax; a refusal must give a reason the program pins.
// It is false when the implementation cannot be asked, and the case is skipped.
func (c *checker) refuse(r Refusal, key string, candidates [][]byte, verify func(root []byte) error) bool {
	reasons := c.reasons(key, r.Order)
	for _, root := range candidates {
		err := verify(root)
		if why, ok := unaskable(err); ok {
			c.skip(r.Name, why)
			return false
		}
		if err == nil {
			c.lax[r.Name] = fmt.Sprintf("accepted with root %x", root)
			return true
		}
		if len(reasons) > 0 {
			if !containsAny(err.Error(), reasons) {
				c.fail("%s: refused for %q, which names none of %q", r.Name, err.Error(), reasons)
				return true
			}
			c.reasonsChecked++
		}
	}
	return true
}

// reasons is the text the program pins for a refusal under key, one of which the
// implementation's error must contain. In a case about the order of two checks, its
// input fails both, and the implementation may make either first: then the text for any
// refusal of the same kind will do.
func (c *checker) reasons(key string, order bool) []string {
	reasons := c.impl.Reasons[key]
	if !order || len(reasons) == 0 {
		return reasons
	}
	kind, _, _ := strings.Cut(key, ":")
	reasons = nil
	for _, k := range sortedKeys(c.impl.Reasons) {
		if strings.HasPrefix(k, kind+":") {
			reasons = append(reasons, c.impl.Reasons[k]...)
		}
	}
	return reasons
}

func (c *checker) summary(f *File) string {
	parts := []string{}
	add := func(format string, args ...any) { parts = append(parts, fmt.Sprintf(format, args...)) }

	add("%d trees: %d leaf hashes, %d prefix roots", c.trees, c.leafHashes, c.prefixRoots)
	add("inclusion: %d tree proofs verified, %d generated, %d subtree lists; %d of %d accepts verified",
		c.inclusionVerified, c.inclusionGenerated, c.inclusionIDs, c.inclAccepts, len(f.InclusionAccepts))
	if c.impl.VerifyInclusionData != nil {
		add("%d verdicts also from the leaf data, the same", c.fromData)
	}
	add("%d of %d refusals refused against every candidate root (%d reasons checked), %d the library's own",
		c.inclRefused-countPrefix(c.lax, "inclusion_refusals: "), len(f.InclusionRefusals), c.reasonsChecked, c.inclLibrary)
	if c.impl.VerifyConsistency == nil {
		add("consistency: none (the implementation has no consistency proofs)")
	} else {
		add("consistency: %d tree proofs verified, %d generated, %d subtree lists; %d of %d accepts verified",
			c.consistencyVerified, c.consistencyGenerated, c.consistIDs, c.consAccepts, len(f.ConsistencyAccepts))
		add("%d of %d refusals refused, %d the library's own",
			c.consRefused-countPrefix(c.lax, "consistency_refusals: "), len(f.ConsistencyRefusals), c.consLibrary)
	}
	add("not asked: %d refusals whose JSON values no []byte or uint64 holds, %d cases past MaxSize", c.jsonTyped, c.pastMax)
	add("skipped %s", describe(c.skipped))
	add("accepted refusals %s", describe(c.lax))
	add("binary_refusals and hash_text are the library's own encodings")
	return strings.Join(parts, "; ")
}

// countPrefix is how many names in the set start with section.
func countPrefix(set map[string]string, section string) int {
	n := 0
	for name := range set {
		if strings.HasPrefix(name, section) {
			n++
		}
	}
	return n
}

func describe(set map[string]string) string {
	if len(set) == 0 {
		return "none"
	}
	names := sortedKeys(set)
	for i, n := range names {
		names[i] = fmt.Sprintf("%q", n)
	}
	return fmt.Sprintf("%d: %s", len(names), strings.Join(names, ", "))
}

// sortedKeys is the map's keys in order. (The module is go 1.22, which has no maps.Keys.)
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func containsAny(s string, subs []string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func hashes(path []Hex) [][]byte {
	out := make([][]byte, len(path))
	for i, h := range path {
		out[i] = h
	}
	return out
}

func show(path [][]byte) string {
	s := make([]string, len(path))
	for i, h := range path {
		s[i] = fmt.Sprintf("%x", h)
	}
	return "[" + strings.Join(s, " ") + "]"
}
