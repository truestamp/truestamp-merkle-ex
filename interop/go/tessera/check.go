// Copyright (c) 2025-2026 Truestamp, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

// The fixture check: every value in the file confirmed with Tessera and
// transparency-dev/merkle (and with the RFC 9162 reference), then the file
// required to be exactly what build produces.

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/transparency-dev/merkle/compact"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/tessera"
	"github.com/transparency-dev/tessera/client"
	"github.com/truestamp/truestamp-merkle-ex/interop/go/ours"
)

// canonical is the file's text: two-space JSON, with each subtree pair kept
// on one line.
func canonical(f *Fixture) []byte {
	return pairRE.ReplaceAll(ours.Encode(f), []byte("[$1, $2]"))
}

var pairRE = regexp.MustCompile(`\[\n\s+(\d+),\n\s+(\d+)\n\s+\]`)

// builtTree is a tree of the file, rebuilt from its leaves.
type builtTree struct {
	name       string
	size       uint64
	leafHashes [][]byte
	log        *tileLog
	ref        *ours.RFCTree
	generated  bool // by the u64be rule from 0, a prefix of the largest such tree
}

func (c *checker) checkFixture(f *Fixture) {
	if f.EmptyRoot == nil || *f.EmptyRoot != x(hasher.EmptyRoot()) {
		c.fail("empty_root: %v, want %x", f.EmptyRoot, hasher.EmptyRoot())
	}
	overrides := 0
	for _, in := range f.Inclusion {
		if in.RFC9162Valid != nil {
			overrides++
		}
	}
	for _, cs := range f.Consistency {
		if cs.RFC9162Valid != nil {
			overrides++
		}
	}
	c.overrides = overrides
	if (overrides > 0) != (len(f.Deviations) > 0) || len(f.Discrepancies) != 0 {
		c.fail("%d deviations and %d discrepancies listed, %d cases with rfc9162_valid", len(f.Deviations), len(f.Discrepancies), overrides)
	}
	for _, hc := range f.HashChecks {
		c.checkHash(hc)
	}

	trees := map[string]*builtTree{}
	var grown *builtTree
	for _, t := range f.Trees {
		bt := c.checkTree(t)
		if bt == nil {
			continue
		}
		key := treeKey(t.Root, t.TreeSize)
		if _, dup := trees[key]; dup {
			c.fail("tree %s: another tree has the same root and size", t.Name)
		}
		trees[key] = bt
		if bt.generated && (grown == nil || bt.size > grown.size) {
			grown = bt
		}
	}
	for _, in := range f.Inclusion {
		c.guard("inclusion "+in.Name, func() { c.checkInclusion(in, trees, grown) })
	}
	for _, cs := range f.Consistency {
		c.guard("consistency "+cs.Name, func() { c.checkConsistency(cs, trees, grown) })
	}
}

func treeKey(root string, size uint64) string { return fmt.Sprintf("%s/%d", root, size) }

func (c *checker) checkHash(hc HashCheck) {
	var got []byte
	var want []byte
	switch {
	case hc.Kind == "leaf" && hc.InputHex != nil && hc.Left == nil && hc.Right == nil:
		in, err := hexOf(*hc.InputHex)
		if err != nil {
			c.fail("hash check %s: %v", hc.Name, err)
			return
		}
		got, want = tessera.NewEntry(in).LeafHash(), ours.RFC9162.Leaf(in)
	default:
		c.fail("hash check %s: kind %q with these members is not one this file has", hc.Name, hc.Kind)
		return
	}
	if x(got) != hc.Hash || !bytes.Equal(got, want) {
		c.fail("hash check %s: Tessera's leaf hash %x, RFC 9162's %x, the file's %s", hc.Name, got, want, hc.Hash)
		return
	}
	c.hashChecks++
}

// treeLeaves is a tree's leaf hashes, from its list or its rule, checked
// against its leaf data where it lists them.
func treeLeaves(t Tree) ([][]byte, bool, error) {
	var hashes [][]byte
	generated := false
	switch {
	case t.LeafHashes != nil && t.LeafDataRule == nil:
		for _, s := range t.LeafHashes {
			h, err := hexOf(s)
			if err != nil || len(h) != 32 {
				return nil, false, fmt.Errorf("leaf hash %q", s)
			}
			hashes = append(hashes, h)
		}
		if t.LeafData != nil {
			if len(t.LeafData) != len(hashes) {
				return nil, false, fmt.Errorf("%d leaf_data, %d leaf_hashes", len(t.LeafData), len(hashes))
			}
			for i, s := range t.LeafData {
				d, err := hexOf(s)
				if err != nil {
					return nil, false, err
				}
				if !bytes.Equal(tessera.NewEntry(d).LeafHash(), hashes[i]) {
					return nil, false, fmt.Errorf("leaf %d: leaf_hashes is not the leaf hash of leaf_data", i)
				}
			}
		}
	case t.LeafDataRule != nil && t.LeafHashes == nil && t.LeafData == nil:
		if t.LeafDataRule.Encoding != genEncoding {
			return nil, false, fmt.Errorf("leaf_data_rule encoding %q", t.LeafDataRule.Encoding)
		}
		for i := range t.TreeSize {
			hashes = append(hashes, tessera.NewEntry(u64be(t.LeafDataRule.First+i)).LeafHash())
		}
		generated = t.LeafDataRule.First == 0
	default:
		return nil, false, fmt.Errorf("neither leaf_hashes alone nor leaf_data_rule alone")
	}
	if uint64(len(hashes)) != t.TreeSize {
		return nil, false, fmt.Errorf("%d leaves, tree_size %d", len(hashes), t.TreeSize)
	}
	return hashes, generated, nil
}

// checkTree confirms a tree's root three ways: Tessera's integration (the
// checkpoint root), ProofBuilder.SubtreeRoot and client.FetchRangeNodes over
// the integration's tiles (what a client computes from the tiles), and RFC 9162's
// MTH. It also confirms the tiles against the tlog-tiles definition.
func (c *checker) checkTree(t Tree) *builtTree {
	leaves, generated, err := treeLeaves(t)
	if err != nil {
		c.fail("tree %s: %v", t.Name, err)
		return nil
	}
	l, err := integrate(leaves)
	if err != nil {
		c.fail("tree %s: integrate: %v", t.Name, err)
		return nil
	}
	ref := ours.RFC9162.Tree(leaves)
	roots := map[string][]byte{"integration": l.root, "RFC 9162 MTH": ref.MTH(0, t.TreeSize)}
	if t.TreeSize > 0 {
		ctx := context.Background()
		pb, _, err := proofBuilder(t.TreeSize, l.tiles)
		if err == nil {
			roots["ProofBuilder.SubtreeRoot"], err = pb.SubtreeRoot(ctx, 0, t.TreeSize)
		}
		if err != nil {
			c.fail("tree %s: SubtreeRoot: %v", t.Name, err)
		}
		nodes, err := client.FetchRangeNodes(ctx, t.TreeSize, newTileServer(l.tiles).fetch)
		if err == nil {
			var r *compact.Range
			if r, err = (&compact.RangeFactory{Hash: hasher.HashChildren}).NewRange(0, t.TreeSize, nodes); err == nil {
				roots["FetchRangeNodes"], err = r.GetRootHash(nil)
			}
		}
		if err != nil {
			c.fail("tree %s: FetchRangeNodes: %v", t.Name, err)
		}
	}
	for _, how := range slices.Sorted(maps.Keys(roots)) {
		if x(roots[how]) != t.Root {
			c.fail("tree %s: root %s, %s gives %x", t.Name, t.Root, how, roots[how])
			return nil
		}
		c.rootsCompared++
	}
	if err := sameTiles(l.tiles, c2spTiles(ref, t.TreeSize)); err != nil {
		c.fail("tree %s: Tessera's tiles are not the tlog-tiles definition's: %v", t.Name, err)
	}
	c.tilesCompared += len(l.tiles)
	c.trees++
	c.treeLeaves += len(leaves)
	if t.LeafDataRule != nil {
		c.ruleTrees++
	}
	return &builtTree{name: t.Name, size: t.TreeSize, leafHashes: leaves, log: l, ref: ref, generated: generated}
}

// verdicts checks a case's two verdicts and its name and expectation, and
// counts it.
func (c *checker) verdicts(section, name string, valid bool, rfc9162Valid *bool, upstream string, impl, rfc bool) {
	switch {
	case strings.HasPrefix(name, "published: "):
		c.published++
	case strings.HasPrefix(name, "generated: "):
		c.generated++
	default:
		c.fail("%s %s: the name is neither published: nor generated:", section, name)
	}
	name = section + " " + name
	if impl != valid {
		c.fail("%s: valid is %t, transparency-dev/merkle says %t", name, valid, impl)
	}
	expected := valid
	if rfc9162Valid != nil {
		if *rfc9162Valid == valid {
			c.fail("%s: rfc9162_valid is given but equals valid", name)
		}
		expected = *rfc9162Valid
	}
	if rfc != expected {
		c.fail("%s: RFC 9162 says %t, the file %t", name, rfc, expected)
	} else {
		c.rfcAgreed++
	}
	switch upstream {
	case "none":
	case "valid", "invalid":
		if (upstream == "valid") != valid {
			c.fail("%s: upstream_expectation %s, verdict %t", name, upstream, valid)
		}
		c.upstreamAsserted++
	default:
		c.fail("%s: upstream_expectation %q", name, upstream)
	}
}

func decodeAll(ss []string) ([][]byte, error) {
	if ss == nil {
		return nil, fmt.Errorf("path missing")
	}
	out := make([][]byte, len(ss))
	for i, s := range ss {
		b, err := hexOf(s)
		if err != nil {
			return nil, err
		}
		out[i] = b
	}
	return out, nil
}

func (c *checker) checkInclusion(in Inclusion, trees map[string]*builtTree, grown *builtTree) {
	leaf, err1 := hexOf(in.LeafHash)
	root, err2 := hexOf(in.Root)
	path, err3 := decodeAll(in.Path)
	if err := firstErr(err1, err2, err3); err != nil {
		c.fail("inclusion %s: %v", in.Name, err)
		return
	}
	c.inclusion++
	if in.Valid {
		c.inclusionValid++
	}
	impl := proof.VerifyInclusion(hasher, in.LeafIndex, in.TreeSize, leaf, path, root) == nil
	c.verdicts("inclusion", in.Name, in.Valid, in.RFC9162Valid, in.UpstreamExpectation, impl,
		ours.RFC9162.VerifyInclusionHashes(leaf, in.LeafIndex, in.TreeSize, path, root))

	if in.Subtrees != nil {
		nodes, err := proof.Inclusion(in.LeafIndex, in.TreeSize)
		if err != nil || !slices.Equal(subtrees(nodes.IDs), *in.Subtrees) {
			c.fail("inclusion %s: subtrees %v, proof.Inclusion's node IDs %v (%v)", in.Name, *in.Subtrees, subtrees(nodes.IDs), err)
		} else {
			c.subtreeLists++
		}
	}
	tr := trees[treeKey(in.Root, in.TreeSize)]
	if !in.Valid || tr == nil {
		return
	}
	ctx := context.Background()
	build := func(srv *tileServer) ([][]byte, error) {
		pb, err := client.NewProofBuilder(ctx, in.TreeSize, srv.fetch)
		if err != nil {
			return nil, err
		}
		return pb.InclusionProof(ctx, in.LeafIndex)
	}
	srv := newTileServer(tr.log.tiles)
	got, err := build(srv)
	if err != nil || !equalPaths(got, path) {
		c.fail("inclusion %s: ProofBuilder gives %x (%v)", in.Name, got, err)
		return
	}
	c.pathsRebuilt++
	nodes, _ := proof.Inclusion(in.LeafIndex, in.TreeSize)
	if fetched, _ := srv.requested(); !slices.Equal(fetched, tilesOf(nodes.IDs, in.TreeSize)) {
		c.fail("inclusion %s: ProofBuilder fetched %v", in.Name, fetched)
	} else {
		c.tileSetsChecked++
	}
	if !equalPaths(tr.ref.Path(in.LeafIndex, in.TreeSize), path) {
		c.fail("inclusion %s: the path is not RFC 9162's PATH", in.Name)
	} else {
		c.refPathsAgree++
	}
	if tr.generated && grown != nil && grown.size > tr.size {
		gs := grownServer(tr.log, grown.log)
		if got, err := build(gs); err != nil || !equalPaths(got, path) {
			c.fail("inclusion %s: over the grown log's tiles ProofBuilder gives %x (%v)", in.Name, got, err)
		} else {
			c.fallbackProofs++
			c.fallbackFetches += gs.fallbacks
		}
	}
}

func (c *checker) checkConsistency(cs Consistency, trees map[string]*builtTree, grown *builtTree) {
	root1, err1 := hexOf(cs.Root1)
	root2, err2 := hexOf(cs.Root2)
	path, err3 := decodeAll(cs.Path)
	if err := firstErr(err1, err2, err3); err != nil {
		c.fail("consistency %s: %v", cs.Name, err)
		return
	}
	c.consistency++
	if cs.Valid {
		c.consistencyValid++
	}
	impl := proof.VerifyConsistency(hasher, cs.TreeSize1, cs.TreeSize2, path, root1, root2) == nil
	c.verdicts("consistency", cs.Name, cs.Valid, cs.RFC9162Valid, cs.UpstreamExpectation, impl,
		ours.RFC9162.VerifyConsistencyHashes(cs.TreeSize1, cs.TreeSize2, path, root1, root2))

	if cs.Subtrees != nil {
		nodes, err := proof.Consistency(cs.TreeSize1, cs.TreeSize2)
		if err != nil || !slices.Equal(subtrees(nodes.IDs), *cs.Subtrees) {
			c.fail("consistency %s: subtrees %v, proof.Consistency's node IDs %v (%v)", cs.Name, *cs.Subtrees, subtrees(nodes.IDs), err)
		} else {
			c.subtreeLists++
		}
	}
	tr := trees[treeKey(cs.Root2, cs.TreeSize2)]
	if !cs.Valid || tr == nil {
		return
	}
	ctx := context.Background()
	build := func(size uint64, srv *tileServer) ([][]byte, error) {
		pb, err := client.NewProofBuilder(ctx, size, srv.fetch)
		if err != nil {
			return nil, err
		}
		return pb.ConsistencyProof(ctx, cs.TreeSize1, cs.TreeSize2)
	}
	srv := newTileServer(tr.log.tiles)
	got, err := build(cs.TreeSize2, srv)
	if err != nil || !equalPaths(got, path) {
		c.fail("consistency %s: ProofBuilder gives %x (%v)", cs.Name, got, err)
		return
	}
	c.pathsRebuilt++
	nodes, _ := proof.Consistency(cs.TreeSize1, cs.TreeSize2)
	if fetched, _ := srv.requested(); !slices.Equal(fetched, tilesOf(nodes.IDs, cs.TreeSize2)) {
		c.fail("consistency %s: ProofBuilder fetched %v", cs.Name, fetched)
	} else {
		c.tileSetsChecked++
	}
	if !equalPaths(tr.ref.Proof(cs.TreeSize1, cs.TreeSize2), path) {
		c.fail("consistency %s: the path is not RFC 9162's PROOF", cs.Name)
	} else {
		c.refPathsAgree++
	}
	if tr.generated && grown != nil && grown.size > tr.size {
		// A client holding checkpoint size2 after the log grew: partial tiles
		// answered by full ones.
		gs := grownServer(tr.log, grown.log)
		if got, err := build(cs.TreeSize2, gs); err != nil || !equalPaths(got, path) {
			c.fail("consistency %s: over the grown log's tiles ProofBuilder gives %x (%v)", cs.Name, got, err)
		} else {
			c.fallbackProofs++
			c.fallbackFetches += gs.fallbacks
		}
		// The grown log's own ProofBuilder, asked about two older sizes.
		if got, err := build(grown.size, newTileServer(grown.log.tiles)); err != nil || !equalPaths(got, path) {
			c.fail("consistency %s: a ProofBuilder of size %d gives %x (%v)", cs.Name, grown.size, got, err)
		} else {
			c.olderSizeProofs++
		}
	}
}

func firstErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}
