// Copyright (c) 2025-2026 Truestamp, Inc.
// SPDX-License-Identifier: Apache-2.0
//
// Contains test logic transcribed from github.com/transparency-dev/merkle
// (Apache-2.0, Copyright Google LLC) at v0.0.3-0.20261202192759-29b90f24a06d:
// the TestInclusion and TestConsistency assertions and their failure text
// "accepted bad params" (proof/proof_test.go:114-129 and 396-411), and the
// TestSubtreeHashVectors and TestSubtreeInclusionProofVectors calls
// (testonly/vectors_test.go:70 and 92); and at v0.0.2: verifierCheck and
// verifierConsistencyCheck (proof/verify_test.go:222-270). The upstream license
// is vendored as LICENSE-transparency-dev-merkle; see NOTICE.

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"reflect"
	"slices"
	"strings"

	//lint:ignore SA1019 trillian@v1.4.2's verifier is the second verifier, deprecated or not
	"github.com/google/trillian/merkle/logverifier" // nolint:staticcheck
	//lint:ignore SA1019 the hasher trillian@v1.4.2's verifier takes
	trillianrfc "github.com/google/trillian/merkle/rfc6962" // nolint:staticcheck
	"github.com/transparency-dev/merkle/compact"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/merkle/testonly"
	"github.com/truestamp/truestamp-merkle-ex/interop/go/ours"
)

type checker struct {
	errs []string

	hashChecks      int
	trees           int
	treeLeaves      int
	inclusion       int
	valid, invalid  int
	proverConfirmed int
	trillianAgreed  int
	mainMatched     int
	mainFiles       int
	literalChecks   int
	discrepancies   int
	publishedCases  int
	generatedCases  int
	publishedTrees  int
	generatedTrees  int
	ruleTrees       int
	ruleLeaves      int
	rfcAgreed       int
	bareRFCDiffers  []string
	tiRows          int
	tiCases         int
	tcRows          int
	tcCases         int
	svHashRows      int // TestSubtreeHashVectors rows folded into the digest
	svProofRows     int // TestSubtreeInclusionProofVectors rows folded into the digest
	svStart0Rows    int // of which start = 0
	svDigests       int // digest reproductions that matched (2 tests x 3 computations)
	svCases         int // start = 0 rows listed in the fixture and confirmed

	inclSubtrees, rehashConfirmed, trillianSize      int
	consistency, consValid, consInvalid              int
	consPublished, consGenerated, consSubtrees       int
	consProverConfirmed, consRFCAgreed               int
	consTrillianAgreed                               int
	consTrillianEmpty, consTrillianSize              int // accepted by Trillian only
	consFiles, consFilesListed, consFilesRegenerated int
	consFlipped, consAdded                           int

	nodeCache map[*testonly.Tree]map[compact.NodeID][]byte
}

func (c *checker) fail(format string, args ...any) {
	c.errs = append(c.errs, fmt.Sprintf(format, args...))
}

func unhex(c *checker, what, s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		c.fail("%s: bad hex %q: %v", what, s, err)
	}
	return b
}

func unhexList(c *checker, what string, ss []string) [][]byte {
	out := make([][]byte, len(ss))
	for i, s := range ss {
		out[i] = unhex(c, fmt.Sprintf("%s[%d]", what, i), s)
	}
	return out
}

// selfCheckUpstream confirms that the verbatim copies equal what the
// implementation exports, and reruns upstream's own assertions over the
// copied literals using the implementation's functions.
func (c *checker) selfCheckUpstream() {
	h := rfc6962.DefaultHasher

	// The testonly constants are importable: the copies must be identical.
	if !reflect.DeepEqual(LeafInputs(), testonly.LeafInputs()) {
		c.fail("LeafInputs copy differs from testonly.LeafInputs()")
	}
	if !reflect.DeepEqual(NodeHashes(), testonly.NodeHashes()) {
		c.fail("NodeHashes copy differs from testonly.NodeHashes()")
	}
	if !reflect.DeepEqual(RootHashes(), testonly.RootHashes()) {
		c.fail("RootHashes copy differs from testonly.RootHashes()")
	}
	if !bytes.Equal(EmptyRootHash(), testonly.EmptyRootHash()) {
		c.fail("EmptyRootHash copy differs from testonly.EmptyRootHash()")
	}
	c.literalChecks += 4

	// TestRFC6962Hasher.
	for _, v := range rfc6962TestVectors {
		var got []byte
		switch v.kind {
		case "empty":
			got = h.EmptyRoot()
		case "leaf":
			got = h.HashLeaf(v.leaf)
		case "node":
			got = h.HashChildren(v.left, v.right)
		}
		if hex.EncodeToString(got) != v.want {
			c.fail("TestRFC6962Hasher %q: got %x want %s", v.desc, got, v.want)
		}
		c.literalChecks++
	}

	// verify_test.go roots/leaves agree with the constants.
	for i, r := range roots {
		if !bytes.Equal(r, RootHashes()[i+1]) {
			c.fail("verify_test roots[%d] != RootHashes()[%d]", i, i+1)
		}
	}
	if !reflect.DeepEqual(leaves, LeafInputs()) {
		c.fail("verify_test leaves != LeafInputs()")
	}

	// TestVerifyInclusion's verifierCheck over inclusionProofs[1..5]: the
	// implementation's RootFromInclusionProof, VerifyInclusion, its prover,
	// and every corruption rejected.
	tree := testonly.New(h)
	tree.AppendData(LeafInputs()...)
	for i := 1; i < 6; i++ {
		p := inclusionProofs[i]
		leafHash := h.HashLeaf(leaves[p.leaf-1])
		root := roots[p.size-1]
		got, err := proof.RootFromInclusionProof(h, p.leaf-1, p.size, leafHash, p.proof)
		if err != nil || !bytes.Equal(got, root) {
			c.fail("inclusionProofs[%d]: RootFromInclusionProof = %x, %v", i, got, err)
		}
		gotPath, err := tree.InclusionProof(p.leaf-1, p.size)
		if err != nil || !slices.EqualFunc(gotPath, p.proof, bytes.Equal) {
			c.fail("inclusionProofs[%d]: implementation prover path %x != published %x (%v)", i, gotPath, p.proof, err)
		}
		for _, pr := range corruptInclusionProof(p.leaf-1, p.size, p.proof, root, leafHash) {
			if proof.VerifyInclusion(h, pr.leafIndex, pr.treeSize, pr.leafHash, pr.proof, pr.root) == nil {
				c.fail("inclusionProofs[%d]: corruption %q verified", i, pr.desc)
			}
		}
		c.literalChecks++
	}

	// TestRefInclusionProof: the verbatim reference AND the implementation's
	// prover must both reproduce each literal path.
	for _, tc := range refInclusionProofVectors {
		ref := refInclusionProof(LeafInputs()[:tc.size], tc.index, h)
		if !slices.EqualFunc(ref, tc.want, bytes.Equal) {
			c.fail("TestRefInclusionProof %d:%d: refInclusionProof %x != literal", tc.index, tc.size, ref)
		}
		got, err := tree.InclusionProof(tc.index, tc.size)
		if err != nil || !slices.EqualFunc(got, tc.want, bytes.Equal) {
			c.fail("TestRefInclusionProof %d:%d: implementation prover %x != literal (%v)", tc.index, tc.size, got, err)
		}
		c.literalChecks++
	}

	// TestRefConsistencyProof: the verbatim reference and the implementation's
	// prover must both reproduce each literal path.
	for _, tc := range refConsistencyProofVectors {
		ref := refConsistencyProof(LeafInputs()[:tc.size2], tc.size2, tc.size1, h, true)
		if !slices.EqualFunc(ref, tc.want, bytes.Equal) {
			c.fail("TestRefConsistencyProof %d:%d: refConsistencyProof %x != literal", tc.size1, tc.size2, ref)
		}
		got, err := tree.ConsistencyProof(tc.size1, tc.size2)
		if err != nil || !slices.EqualFunc(got, tc.want, bytes.Equal) {
			c.fail("TestRefConsistencyProof %d:%d: implementation prover %x != literal (%v)", tc.size1, tc.size2, got, err)
		}
		c.literalChecks++
	}

	// v0.0.2 TestVerifyConsistency's verifierConsistencyCheck over
	// consistencyProofs (verify_test.go:248-270, 373-381), at the pin: each
	// proof verifies, the implementation's prover reproduces it, and every
	// corruptConsistencyProof probe is refused.
	for i, p := range consistencyProofs {
		root1, root2 := roots[p.size1-1], roots[p.size2-1]
		if err := proof.VerifyConsistency(h, p.size1, p.size2, p.proof, root1, root2); err != nil {
			c.fail("consistencyProofs[%d]: %v", i, err)
		}
		if got, err := tree.ConsistencyProof(p.size1, p.size2); err != nil || !slices.EqualFunc(got, p.proof, bytes.Equal) {
			c.fail("consistencyProofs[%d]: implementation prover %x != published %x (%v)", i, got, p.proof, err)
		}
		if len(p.proof) > 0 {
			for _, pr := range corruptConsistencyProof(p.size1, p.size2, root1, root2, p.proof) {
				if proof.VerifyConsistency(h, pr.size1, pr.size2, pr.proof, pr.root1, pr.root2) == nil {
					c.fail("consistencyProofs[%d]: corruption %q verified", i, pr.desc)
				}
			}
		}
		c.literalChecks++
	}

	// The Python sha256_proofs are consistencyProofs[0..3], with their roots.
	for i, t := range ctPySha256Proofs {
		p := consistencyProofs[i]
		path := make([][]byte, len(t.proof))
		for j, s := range t.proof {
			path[j] = mustHex(s)
		}
		if t.oldSize != p.size1 || t.newSize != p.size2 || !slices.EqualFunc(path, p.proof, bytes.Equal) ||
			t.oldRoot != hex.EncodeToString(RootHashes()[p.size1]) || t.newRoot != hex.EncodeToString(RootHashes()[p.size2]) {
			c.fail("ct-python sha256_proofs[%d] is not consistencyProofs[%d] with RootHashes", i, i)
		}
		c.literalChecks++
	}

	// TestGetRootHashGolden, as upstream asserts it: root and visited
	// ephemeral nodes from compact.Range.GetRootHash.
	factory := &compact.RangeFactory{Hash: h.HashChildren}
	for _, tc := range getRootHashGolden {
		rng := factory.NewEmptyRange(0)
		for i := 0; i < tc.size; i++ {
			if err := rng.Append(h.HashLeaf(goldenLeafData(i)), nil); err != nil {
				c.fail("golden %d: Append: %v", tc.size, err)
			}
		}
		visited := []goldenNode{}
		root, err := rng.GetRootHash(func(id compact.NodeID, hash []byte) {
			visited = append(visited, goldenNode{level: id.Level, index: id.Index, hash: base64.StdEncoding.EncodeToString(hash)})
		})
		if err != nil {
			c.fail("golden %d: GetRootHash: %v", tc.size, err)
		}
		if got := base64.StdEncoding.EncodeToString(root); got != tc.wantRoot {
			c.fail("golden %d: root %q want %q", tc.size, got, tc.wantRoot)
		}
		if tc.wantNodes != nil && !reflect.DeepEqual(visited, tc.wantNodes) {
			c.fail("golden %d: visited %v want %v", tc.size, visited, tc.wantNodes)
		}
		c.literalChecks++
	}

	// proof/proof_test.go TestInclusion, as upstream asserts it (lines
	// 114-129): proof.Inclusion rejects the wantErr rows and otherwise returns
	// exactly the listed IDs, begin and end (the ephemeral node ID is ignored).
	for _, tc := range proofTestInclusionCases() {
		nodes, err := proof.Inclusion(tc.index, tc.size)
		if tc.wantErr {
			if err == nil {
				c.fail("TestInclusion/%d:%d: proof.Inclusion accepted bad params", tc.size, tc.index)
			}
		} else if err != nil {
			c.fail("TestInclusion/%d:%d: proof.Inclusion: %v", tc.size, tc.index, err)
		} else {
			_, begin, end := nodes.Ephem()
			if !reflect.DeepEqual(nodes.IDs, tc.want.IDs) || begin != tc.want.begin || end != tc.want.end {
				c.fail("TestInclusion/%d:%d: proof.Inclusion IDs %v [%d:%d], want %v [%d:%d]", tc.size, tc.index, nodes.IDs, begin, end, tc.want.IDs, tc.want.begin, tc.want.end)
			}
		}
		c.tiRows++
		c.literalChecks++
	}

	// proof/proof_test.go TestConsistency, as upstream asserts it (lines
	// 396-411): proof.Consistency rejects the wantErr rows and otherwise
	// returns exactly the listed IDs, begin and end.
	for _, tc := range proofTestConsistencyCases() {
		nodes, err := proof.Consistency(tc.size1, tc.size2)
		if tc.wantErr {
			if err == nil {
				c.fail("TestConsistency/%d:%d: proof.Consistency accepted bad params", tc.size1, tc.size2)
			}
		} else if err != nil {
			c.fail("TestConsistency/%d:%d: proof.Consistency: %v", tc.size1, tc.size2, err)
		} else {
			_, begin, end := nodes.Ephem()
			if !reflect.DeepEqual(nodes.IDs, tc.want.IDs) || begin != tc.want.begin || end != tc.want.end {
				c.fail("TestConsistency/%d:%d: proof.Consistency IDs %v [%d:%d], want %v [%d:%d]", tc.size1, tc.size2, nodes.IDs, begin, end, tc.want.IDs, tc.want.begin, tc.want.end)
			}
		}
		c.tcRows++
		c.literalChecks++
	}

	// python/ct/crypto/merkle_test.py:80-86 test_hash_full_tree: the formula
	// on the implementation's hasher equals the implementation's tree root.
	{
		abcde := testonly.New(h)
		for _, ch := range []byte(ctPyHashFullTreeLeaves) {
			abcde.AppendData([]byte{ch})
		}
		if got := ctPyHashFullTreeRoot(h); !bytes.Equal(got, abcde.Hash()) {
			c.fail("ct-python test_hash_full_tree: formula %x, testonly.Tree root %x", got, abcde.Hash())
		}
		c.literalChecks++
	}

	// Lineage literals that are checkable on their own.
	for _, v := range ctCppLeaves {
		if got := hex.EncodeToString(h.HashLeaf(mustHex(v.input))); got != v.output {
			c.fail("ct-cpp leaf %q: %s want %s", v.input, got, v.output)
		}
		c.literalChecks++
	}
	for _, v := range ctCppNodes {
		if got := hex.EncodeToString(h.HashChildren(mustHex(v.left), mustHex(v.right))); got != v.output {
			c.fail("ct-cpp node: %s want %s", got, v.output)
		}
		c.literalChecks++
	}
	if got := hex.EncodeToString(h.HashLeaf(mustHex(ctPyRawHexLeaf))); got != ctPyLeafHash {
		c.fail("ct-python raw leaf hash %s want %s", got, ctPyLeafHash)
	}
	c.literalChecks++
}

// checkSubtrees confirms a case's subtrees are the implementation's node IDs
// for it and, where the file holds the case's tree, that Nodes.Rehash over
// those nodes' hashes in that tree is the case's path: Tessera's way of
// building a proof from stored nodes.
func (c *checker) checkSubtrees(what string, want []Subtree, nodes proof.Nodes, err error, path [][]byte, mt *testonly.Tree) {
	if err != nil {
		c.fail("%s: subtrees given, but the implementation builds no proof: %v", what, err)
		return
	}
	if got := *subtreeList(nodes.IDs); !reflect.DeepEqual(got, want) {
		c.fail("%s: subtrees %v, the implementation's node IDs %v", what, want, got)
		return
	}
	if mt == nil {
		return
	}
	stored := c.nodeHashes(mt)
	hashes := make([][]byte, len(nodes.IDs))
	for i, id := range nodes.IDs {
		if hashes[i] = stored[id]; hashes[i] == nil {
			c.fail("%s: the tree has no node %v", what, id)
			return
		}
	}
	got, err := nodes.Rehash(hashes, rfc6962.DefaultHasher.HashChildren)
	if err != nil || !slices.EqualFunc(got, path, bytes.Equal) {
		c.fail("%s: Nodes.Rehash over the tree's nodes gives %x, not the path (%v)", what, got, err)
		return
	}
	c.rehashConfirmed++
}

// nodeHashes is every perfect subtree hash of a tree, as compact.Range
// reports them while appending its leaves.
func (c *checker) nodeHashes(mt *testonly.Tree) map[compact.NodeID][]byte {
	if c.nodeCache == nil {
		c.nodeCache = map[*testonly.Tree]map[compact.NodeID][]byte{}
	}
	if m := c.nodeCache[mt]; m != nil {
		return m
	}
	m := map[compact.NodeID][]byte{}
	rng := (&compact.RangeFactory{Hash: rfc6962.DefaultHasher.HashChildren}).NewEmptyRange(0)
	for i := uint64(0); i < mt.Size(); i++ {
		if err := rng.Append(mt.LeafHash(i), func(id compact.NodeID, hash []byte) { m[id] = hash }); err != nil {
			c.fail("compact Append: %v", err)
		}
	}
	c.nodeCache[mt] = m
	return m
}

// treeKey finds the trees of the file that a case's root and size name.
type treeKey struct {
	size uint64
	root string
}

// checkFixture verifies every value in the loaded file with the
// implementation's functions, independently of build().
func (c *checker) checkFixture(f *Fixture) {
	h := rfc6962.DefaultHasher
	th := trillianrfc.DefaultHasher
	tv := logverifier.New(th)

	if f.EmptyRoot == nil {
		c.fail("empty_root is null")
	} else {
		er := unhex(c, "empty_root", *f.EmptyRoot)
		if !bytes.Equal(er, h.EmptyRoot()) || !bytes.Equal(er, testonly.New(h).HashAt(0)) || !bytes.Equal(er, th.EmptyRoot()) {
			c.fail("empty_root %s not reproduced", *f.EmptyRoot)
		}
	}

	names := map[string]bool{}
	dup := func(kind, name string) {
		k := kind + "\x00" + name
		if names[k] {
			c.fail("duplicate %s name %q", kind, name)
		}
		names[k] = true
	}

	for _, hc := range f.HashChecks {
		dup("hash", hc.Name)
		c.hashChecks++
		want := unhex(c, hc.Name, hc.Hash)
		var got, gotT []byte
		switch hc.Kind {
		case "leaf":
			if hc.InputHex == nil || hc.Left != nil || hc.Right != nil {
				c.fail("%s: malformed leaf check", hc.Name)
				continue
			}
			in := unhex(c, hc.Name, *hc.InputHex)
			got, gotT = h.HashLeaf(in), th.HashLeaf(in)
		case "node":
			if hc.InputHex != nil || hc.Left == nil || hc.Right == nil {
				c.fail("%s: malformed node check", hc.Name)
				continue
			}
			l, r := unhex(c, hc.Name, *hc.Left), unhex(c, hc.Name, *hc.Right)
			got, gotT = h.HashChildren(l, r), th.HashChildren(l, r)
		default:
			c.fail("%s: unknown kind %q", hc.Name, hc.Kind)
			continue
		}
		if !bytes.Equal(got, want) {
			c.fail("hash check %q: implementation %x, fixture %x", hc.Name, got, want)
		}
		if !bytes.Equal(gotT, want) {
			c.fail("hash check %q: trillian %x, fixture %x", hc.Name, gotT, want)
		}
	}

	treesByKey := map[treeKey][]*testonly.Tree{}
	treeLeafHashes := map[*testonly.Tree][]string{}
	factory := &compact.RangeFactory{Hash: h.HashChildren}
	for i := range f.Trees {
		t := &f.Trees[i]
		dup("tree", t.Name)
		c.trees++
		if strings.HasPrefix(t.Name, "generated:") {
			c.generatedTrees++
		} else {
			c.publishedTrees++
		}
		var hashes [][]byte
		leafHex := t.LeafHashes
		if t.LeafDataRule != nil {
			// Leaves from the rule, hashed by the implementation.
			if t.LeafData != nil || t.LeafHashes != nil {
				c.fail("tree %q: leaf_data_rule with leaf_data or leaf_hashes not null", t.Name)
				continue
			}
			if t.LeafDataRule.Encoding == "u16le" && t.TreeSize > 1<<16 {
				c.fail("tree %q: leaf_data_rule tree_size %d exceeds the %d leaves u16le can name", t.Name, t.TreeSize, 1<<16)
				continue
			}
			if t.LeafDataRule.Encoding == "decimal_ascii" && (!strings.HasPrefix(t.Name, pGenerated) || t.TreeSize > generatedEntries) {
				c.fail("tree %q: decimal_ascii is used only for generated: trees of up to %d leaves", t.Name, generatedEntries)
				continue
			}
			c.ruleTrees++
			hashes = make([][]byte, 0, t.TreeSize)
			for j := uint64(0); j < t.TreeSize; j++ {
				i := t.LeafDataRule.First + j
				d, err := ruleLeafData(t.LeafDataRule, i)
				if err != nil {
					c.fail("tree %q: leaf %d: %v", t.Name, i, err)
					break
				}
				if strings.HasPrefix(t.Name, pGolden) && !bytes.Equal(d, goldenLeafData(int(i))) {
					c.fail("tree %q: rule leaf %d = %x, compact/range_test.go:474 gives %x", t.Name, i, d, goldenLeafData(int(i)))
				}
				if strings.HasPrefix(t.Name, pGenerated) && i < generatedEntries && !bytes.Equal(d, genEntries(i + 1)[i]) {
					c.fail("tree %q: rule leaf %d = %x, genEntries gives %x", t.Name, i, d, genEntries(i + 1)[i])
				}
				hashes = append(hashes, h.HashLeaf(d))
			}
			c.ruleLeaves += len(hashes)
			if uint64(len(hashes)) != t.TreeSize {
				continue
			}
			leafHex = make([]string, len(hashes))
			for j, lh := range hashes {
				leafHex[j] = hex.EncodeToString(lh)
			}
		} else {
			if t.LeafHashes == nil {
				c.fail("tree %q: neither leaf_hashes nor leaf_data_rule", t.Name)
				continue
			}
			if t.TreeSize != uint64(len(t.LeafHashes)) {
				c.fail("tree %q: tree_size %d but %d leaf hashes", t.Name, t.TreeSize, len(t.LeafHashes))
				continue
			}
			hashes = unhexList(c, t.Name, t.LeafHashes)
		}
		if t.LeafData != nil {
			if len(t.LeafData) != len(t.LeafHashes) {
				c.fail("tree %q: %d leaf_data vs %d leaf_hashes", t.Name, len(t.LeafData), len(t.LeafHashes))
				continue
			}
			for j, d := range t.LeafData {
				if !bytes.Equal(h.HashLeaf(unhex(c, t.Name, d)), hashes[j]) {
					c.fail("tree %q: leaf_hashes[%d] is not HashLeaf(leaf_data[%d])", t.Name, j, j)
				}
			}
		}
		c.treeLeaves += len(hashes)
		root := unhex(c, t.Name, t.Root)
		mt := testonly.New(h)
		mt.Append(hashes...)
		if !bytes.Equal(mt.Hash(), root) {
			c.fail("tree %q: testonly.Tree root %x, fixture %s", t.Name, mt.Hash(), t.Root)
		}
		rng := factory.NewEmptyRange(0)
		for _, lh := range hashes {
			if err := rng.Append(lh, nil); err != nil {
				c.fail("tree %q: compact Append: %v", t.Name, err)
			}
		}
		cr, err := rng.GetRootHash(nil)
		if err != nil {
			c.fail("tree %q: compact GetRootHash: %v", t.Name, err)
		}
		if len(hashes) == 0 {
			if cr != nil {
				c.fail("tree %q: compact range root of empty tree is %x, expected nil (upstream behaviour)", t.Name, cr)
			}
		} else if !bytes.Equal(cr, root) {
			c.fail("tree %q: compact.Range root %x, fixture %s", t.Name, cr, t.Root)
		}
		k := treeKey{t.TreeSize, t.Root}
		treesByKey[k] = append(treesByKey[k], mt)
		treeLeafHashes[mt] = leafHex
	}

	var computedDiscrepancies []string
	for _, in := range f.Inclusion {
		dup("inclusion", in.Name)
		c.inclusion++
		if strings.HasPrefix(in.Name, "generated:") {
			c.generatedCases++
		} else {
			c.publishedCases++
		}
		if in.Path == nil {
			c.fail("inclusion %q: path is null", in.Name)
		}
		leafHash := unhex(c, in.Name, in.LeafHash)
		root := unhex(c, in.Name, in.Root)
		path := unhexList(c, in.Name, in.Path)
		err := proof.VerifyInclusion(h, in.LeafIndex, in.TreeSize, leafHash, path, root)
		got := err == nil
		if got != in.Valid {
			c.fail("inclusion %q: fixture valid=%v, proof.VerifyInclusion valid=%v (%v)", in.Name, in.Valid, got, err)
		}
		var provedBy *testonly.Tree
		if got {
			c.valid++
			calc, err := proof.RootFromInclusionProof(h, in.LeafIndex, in.TreeSize, leafHash, path)
			if err != nil || !bytes.Equal(calc, root) {
				c.fail("inclusion %q: RootFromInclusionProof %x (%v)", in.Name, calc, err)
			}
			// Prover: if the tree is in the file, the implementation must
			// produce exactly this path.
			for _, mt := range treesByKey[treeKey{in.TreeSize, in.Root}] {
				if treeLeafHashes[mt][in.LeafIndex] != in.LeafHash {
					continue
				}
				pp, err := mt.InclusionProof(in.LeafIndex, in.TreeSize)
				if err != nil || !slices.EqualFunc(pp, path, bytes.Equal) {
					c.fail("inclusion %q: testonly.Tree.InclusionProof %x differs from fixture path (%v)", in.Name, pp, err)
				} else {
					c.proverConfirmed++
				}
				provedBy = mt
				break
			}
		} else {
			c.invalid++
		}
		if in.Subtrees != nil {
			nodes, err := proof.Inclusion(in.LeafIndex, in.TreeSize)
			c.checkSubtrees("inclusion "+in.Name, *in.Subtrees, nodes, err, path, provedBy)
			c.inclSubtrees++
		}
		// Second verifier: trillian@v1.4.2 logverifier (int64 indexes; a
		// uint64 above MaxInt64 becomes negative there, as it did in the
		// int64-era Trillian tests that produced these corruptions).
		// It does not check the length of path nodes, which the pin does
		// (proof/verify.go:100-102): that is the one known difference.
		terr := tv.VerifyInclusionProof(int64(in.LeafIndex), int64(in.TreeSize), path, root, leafHash)
		switch {
		case (terr == nil) == got:
			c.trillianAgreed++
		case terr == nil && strings.Contains(err.Error(), "has unexpected size"):
			c.trillianSize++
		default:
			c.fail("inclusion %q: trillian@v1.4.2 logverifier valid=%v, transparency-dev valid=%v", in.Name, terr == nil, got)
		}
		// RFC 9162 section 2.1.3.2, by the independent reference (rfc9162.go):
		// rfc9162_valid must be present exactly when it differs from the
		// implementation's verdict, and must be the RFC answer.
		rfc := ours.RFC9162.VerifyInclusionHashes(leafHash, in.LeafIndex, in.TreeSize, path, root)
		if rfc == got {
			c.rfcAgreed++
			if in.RFC9162Valid != nil {
				c.fail("inclusion %q: rfc9162_valid present but RFC 9162 agrees with the implementation", in.Name)
			}
		} else {
			computedDiscrepancies = append(computedDiscrepancies, in.Name+" (RFC 9162)")
			if in.RFC9162Valid == nil || *in.RFC9162Valid != rfc {
				c.fail("inclusion %q: RFC 9162 section 2.1.3.2 valid=%v, implementation valid=%v, rfc9162_valid must be %v", in.Name, rfc, got, rfc)
			}
		}
		if bare := ours.RFC9162.VerifyInclusion(leafHash, in.LeafIndex, in.TreeSize, path, root); bare != rfc {
			c.bareRFCDiffers = append(c.bareRFCDiffers, in.Name)
		}
		switch in.UpstreamExpectation {
		case "valid", "invalid":
			if (in.UpstreamExpectation == "valid") != got {
				computedDiscrepancies = append(computedDiscrepancies, in.Name)
			}
		case "none":
		default:
			c.fail("inclusion %q: bad upstream_expectation %q", in.Name, in.UpstreamExpectation)
		}
	}
	computedDiscrepancies = append(computedDiscrepancies, c.checkConsistencyCases(f, treesByKey)...)
	c.discrepancies = len(computedDiscrepancies)
	if len(computedDiscrepancies) != len(f.Discrepancies) {
		c.fail("discrepancies: computed %d (%v), fixture lists %d", len(computedDiscrepancies), computedDiscrepancies, len(f.Discrepancies))
	}
	// The notes name exactly two cases that only the typed reading rejects.
	if len(c.bareRFCDiffers) != 2 || !strings.Contains(c.bareRFCDiffers[0], "TestVerifyInclusionSingleEntry test:3") || c.bareRFCDiffers[1] != craftedInclusionName {
		c.fail("bare (untyped) RFC 9162 reading differs on %v, the notes name only TestVerifyInclusionSingleEntry test:3 and %q", c.bareRFCDiffers, craftedInclusionName)
	}
}

// checkConsistencyCases verifies every consistency case with the
// implementation's functions, a second verifier and the RFC transcription,
// and returns the discrepancies it computes.
func (c *checker) checkConsistencyCases(f *Fixture, treesByKey map[treeKey][]*testonly.Tree) []string {
	h := rfc6962.DefaultHasher
	tv := logverifier.New(trillianrfc.DefaultHasher)
	names := map[string]bool{}
	var discrepancies []string
	for _, cc := range f.Consistency {
		if names[cc.Name] {
			c.fail("duplicate consistency name %q", cc.Name)
		}
		names[cc.Name] = true
		c.consistency++
		if strings.HasPrefix(cc.Name, "generated:") {
			c.consGenerated++
		} else {
			c.consPublished++
		}
		if cc.Path == nil {
			c.fail("consistency %q: path is null", cc.Name)
		}
		root1 := unhex(c, cc.Name, cc.Root1)
		root2 := unhex(c, cc.Name, cc.Root2)
		path := unhexList(c, cc.Name, cc.Path)
		s1, s2 := cc.TreeSize1, cc.TreeSize2
		err := proof.VerifyConsistency(h, s1, s2, path, root1, root2)
		got := err == nil
		if got != cc.Valid {
			c.fail("consistency %q: fixture valid=%v, proof.VerifyConsistency valid=%v (%v)", cc.Name, cc.Valid, got, err)
		}
		var provedBy *testonly.Tree
		if got {
			c.consValid++
			calc, err := proof.RootFromConsistencyProof(h, s1, s2, path, root1)
			if err != nil || !bytes.Equal(calc, root2) {
				c.fail("consistency %q: RootFromConsistencyProof %x (%v)", cc.Name, calc, err)
			}
			// Prover: if the new tree is in the file and its prefix of
			// tree_size_1 has root_1, the implementation must produce
			// exactly this path.
			for _, mt := range treesByKey[treeKey{s2, cc.Root2}] {
				if s1 > mt.Size() || !bytes.Equal(mt.HashAt(s1), root1) {
					continue
				}
				pp, err := mt.ConsistencyProof(s1, s2)
				if err != nil || !slices.EqualFunc(nonNil(pp), path, bytes.Equal) {
					c.fail("consistency %q: testonly.Tree.ConsistencyProof %x differs from fixture path (%v)", cc.Name, pp, err)
				} else {
					c.consProverConfirmed++
				}
				provedBy = mt
				break
			}
		} else {
			c.consInvalid++
		}
		if cc.Subtrees != nil {
			nodes, err := proof.Consistency(s1, s2)
			c.checkSubtrees("consistency "+cc.Name, *cc.Subtrees, nodes, err, path, provedBy)
			c.consSubtrees++
		}
		// Second verifier: trillian@v1.4.2 logverifier. It differs from the
		// pin in two known ways only, both acceptances: from tree_size_1 = 0
		// it accepts (log_verifier.go:113-118, and :103-112 for 0 to 0), as
		// transparency-dev/merkle did before its CHANGELOG's "consistency
		// proofs from size1 = 0 ... now always fail"; and it does not check
		// the length of the nodes or of root_1, which the pin does
		// (proof/verify.go:206-208, :224-226, :258-260).
		terr := tv.VerifyConsistencyProof(int64(s1), int64(s2), root1, root2, path)
		switch {
		case (terr == nil) == got:
			c.consTrillianAgreed++
		case terr == nil && s1 == 0:
			c.consTrillianEmpty++
		case terr == nil && strings.Contains(err.Error(), "has unexpected size"):
			c.consTrillianSize++
		default:
			c.fail("consistency %q: trillian@v1.4.2 logverifier valid=%v (%v), transparency-dev valid=%v (%v)", cc.Name, terr == nil, terr, got, err)
		}
		// RFC 9162 section 2.1.4.2, by the independent reference (rfc9162.go).
		rfc := ours.RFC9162.VerifyConsistencyHashes(s1, s2, path, root1, root2)
		if rfc == got {
			c.consRFCAgreed++
			if cc.RFC9162Valid != nil {
				c.fail("consistency %q: rfc9162_valid present but RFC 9162 agrees with the implementation", cc.Name)
			}
		} else {
			discrepancies = append(discrepancies, cc.Name+" (RFC 9162)")
			if cc.RFC9162Valid == nil || *cc.RFC9162Valid != rfc {
				c.fail("consistency %q: RFC 9162 section 2.1.4.2 valid=%v, implementation valid=%v, rfc9162_valid must be %v", cc.Name, rfc, got, rfc)
			}
		}
		switch cc.UpstreamExpectation {
		case "valid", "invalid":
			if (cc.UpstreamExpectation == "valid") != got {
				discrepancies = append(discrepancies, cc.Name)
			}
		case "none":
		default:
			c.fail("consistency %q: bad upstream_expectation %q", cc.Name, cc.UpstreamExpectation)
		}
	}
	return discrepancies
}

// checkProofTestInclusion confirms, with the implementation's own functions,
// every fixture case materialized from proof/proof_test.go TestInclusion:
// leaf hash (rfc6962 HashLeaf of genEntries[index]), root (testonly.Tree
// over genEntries), and path (proof.Inclusion node IDs, hashed from the
// nodes compact.Range reports while appending, then proof.Nodes.Rehash).
func (c *checker) checkProofTestInclusion(f *Fixture) {
	h := rfc6962.DefaultHasher
	byName := map[string]*Inclusion{}
	for i := range f.Inclusion {
		byName[f.Inclusion[i].Name] = &f.Inclusion[i]
	}
	cases := proofTestInclusionCases()
	entries := genEntries(proofTestEntries())
	tree := testonly.New(h)
	tree.AppendData(entries...)
	nodeHash := map[compact.NodeID][]byte{}
	rng := (&compact.RangeFactory{Hash: h.HashChildren}).NewEmptyRange(0)
	for _, e := range entries {
		if err := rng.Append(h.HashLeaf(e), func(id compact.NodeID, hash []byte) { nodeHash[id] = hash }); err != nil {
			c.fail("TestInclusion: compact Append: %v", err)
		}
	}
	seen := map[string]bool{}
	for _, tc := range cases {
		name := proofTestInclusionName(tc)
		if seen[name] {
			continue
		}
		seen[name] = true
		in := byName[name]
		if in == nil {
			c.fail("TestInclusion/%d:%d: no fixture case %q", tc.size, tc.index, name)
			continue
		}
		c.tiCases++
		if in.LeafIndex != tc.index || in.TreeSize != tc.size {
			c.fail("%s: index/size %d/%d", name, in.LeafIndex, in.TreeSize)
		}
		if in.LeafHash != hex.EncodeToString(h.HashLeaf(entries[tc.index])) {
			c.fail("%s: leaf hash is not HashLeaf(genEntries[%d])", name, tc.index)
		}
		if in.Root != hex.EncodeToString(tree.HashAt(tc.size)) {
			c.fail("%s: root is not testonly.Tree.HashAt(%d) over genEntries", name, tc.size)
		}
		if tc.wantErr {
			if len(in.Path) != 0 || in.Valid || in.UpstreamExpectation != "invalid" {
				c.fail("%s: error row must have an empty path, valid=false, expectation invalid", name)
			}
			continue
		}
		nodes, err := proof.Inclusion(tc.index, tc.size)
		if err != nil {
			c.fail("%s: proof.Inclusion: %v", name, err)
			continue
		}
		hashes := make([][]byte, len(nodes.IDs))
		for i, id := range nodes.IDs {
			if hashes[i] = nodeHash[id]; hashes[i] == nil {
				c.fail("%s: compact.Range reported no node %v", name, id)
			}
		}
		want, err := nodes.Rehash(hashes, h.HashChildren)
		if err != nil || !slices.EqualFunc(want, unhexList(c, name, in.Path), bytes.Equal) {
			c.fail("%s: proof.Nodes.Rehash path %x differs from the fixture (%v)", name, want, err)
		}
		if tp, err := tree.InclusionProof(tc.index, tc.size); err != nil || !slices.EqualFunc(tp, want, bytes.Equal) {
			c.fail("%s: testonly.Tree.InclusionProof %x differs (%v)", name, tp, err)
		}
		if !in.Valid || in.UpstreamExpectation != "none" {
			c.fail("%s: valid row must be valid with expectation none", name)
		}
		if in.Subtrees == nil || !reflect.DeepEqual(*in.Subtrees, *subtreeList(tc.want.IDs)) {
			c.fail("%s: subtrees must be the upstream node IDs", name)
		}
	}
	for _, tc := range cases {
		if tc.wantErr || tc.size <= generatedMaxSize {
			continue
		}
		found := false
		for _, t := range f.Trees {
			if t.Name == proofTestInclusionTreeName(tc.size) {
				found = t.TreeSize == tc.size && t.Root == hex.EncodeToString(tree.HashAt(tc.size))
			}
		}
		if !found {
			c.fail("TestInclusion: tree of size %d over genEntries missing or wrong", tc.size)
		}
	}
}

// checkProofTestConsistency confirms, with the implementation's own
// functions, every fixture case materialized from proof/proof_test.go
// TestConsistency: roots (testonly.Tree over genEntries), path
// (testonly.Tree.ConsistencyProof, and proof.Consistency's node IDs hashed
// from compact.Range's nodes, then proof.Nodes.Rehash) and subtrees (the
// published IDs).
func (c *checker) checkProofTestConsistency(f *Fixture) {
	h := rfc6962.DefaultHasher
	byName := map[string]*Consistency{}
	for i := range f.Consistency {
		byName[f.Consistency[i].Name] = &f.Consistency[i]
	}
	entries := genEntries(proofTestEntries())
	tree := testonly.New(h)
	tree.AppendData(entries...)
	stored := c.nodeHashes(tree)
	for _, tc := range proofTestConsistencyCases() {
		name := proofTestConsistencyName(tc)
		cc := byName[name]
		if cc == nil {
			c.fail("TestConsistency/%d:%d: no fixture case %q", tc.size1, tc.size2, name)
			continue
		}
		c.tcCases++
		if cc.TreeSize1 != tc.size1 || cc.TreeSize2 != tc.size2 {
			c.fail("%s: sizes %d/%d", name, cc.TreeSize1, cc.TreeSize2)
		}
		if cc.Root1 != hex.EncodeToString(tree.HashAt(tc.size1)) || cc.Root2 != hex.EncodeToString(tree.HashAt(tc.size2)) {
			c.fail("%s: roots are not testonly.Tree.HashAt over genEntries", name)
		}
		if tc.wantErr {
			if len(cc.Path) != 0 || cc.Valid || cc.UpstreamExpectation != "invalid" || cc.Subtrees != nil {
				c.fail("%s: error row must have an empty path, valid=false, expectation invalid, no subtrees", name)
			}
			continue
		}
		nodes, err := proof.Consistency(tc.size1, tc.size2)
		if err != nil {
			c.fail("%s: proof.Consistency: %v", name, err)
			continue
		}
		hashes := make([][]byte, len(nodes.IDs))
		for i, id := range nodes.IDs {
			if hashes[i] = stored[id]; hashes[i] == nil {
				c.fail("%s: compact.Range reported no node %v", name, id)
			}
		}
		want, err := nodes.Rehash(hashes, h.HashChildren)
		if err != nil || !slices.EqualFunc(want, unhexList(c, name, cc.Path), bytes.Equal) {
			c.fail("%s: proof.Nodes.Rehash path %x differs from the fixture (%v)", name, want, err)
		}
		if tp, err := tree.ConsistencyProof(tc.size1, tc.size2); err != nil || !slices.EqualFunc(nonNil(tp), want, bytes.Equal) {
			c.fail("%s: testonly.Tree.ConsistencyProof %x differs (%v)", name, tp, err)
		}
		if !cc.Valid || cc.UpstreamExpectation != "none" {
			c.fail("%s: valid row must be valid with expectation none", name)
		}
		if cc.Subtrees == nil || !reflect.DeepEqual(*cc.Subtrees, *subtreeList(tc.want.IDs)) {
			c.fail("%s: subtrees must be the upstream node IDs", name)
		}
	}
}

// checkSubtreeVectors reproduces the two digests of transparency-dev/merkle
// testonly/vectors_test.go (TestSubtreeHashVectors and
// TestSubtreeInclusionProofVectors) over their full row sets, three times:
// with the implementation's subtree API, as the upstream tests call it
// (testonly.Tree.SubtreeHashAt and SubtreeInclusionProof, vectors_test.go:70
// and 92); with the implementation read as RFC 9162 section 2.1 (a
// testonly.Tree over each leaf range D[start:], so that subtree [start, end)
// is HashAt(end - start) and its inclusion proof is InclusionProof(index -
// start, end - start)); and with the verbatim reference functions
// (refRootHash, refInclusionProof) on indepHasher. The last two are the RFC
// 9162 reading of a subtree: MTH(D[start:end]) and PATH(index - start,
// D[start:end]).
func (c *checker) checkSubtreeVectors() {
	h := rfc6962.DefaultHasher
	entries := subtreeVectorEntries()
	trees := make([]*testonly.Tree, len(entries)+1)
	for s := range trees {
		trees[s] = testonly.New(h)
		trees[s].AppendData(entries[s:]...)
	}
	full := testonly.New(h)
	full.AppendData(entries...)
	impl := struct {
		hash  func(start, end uint64) []byte
		proof func(index, start, end uint64) ([][]byte, error)
	}{
		hash: func(start, end uint64) []byte { return trees[start].HashAt(end - start) },
		proof: func(index, start, end uint64) ([][]byte, error) {
			return trees[start].InclusionProof(index-start, end-start)
		},
	}
	ref := struct {
		hash  func(start, end uint64) []byte
		proof func(index, start, end uint64) ([][]byte, error)
	}{
		hash: func(start, end uint64) []byte { return refRootHash(entries[start:end], ih) },
		proof: func(index, start, end uint64) ([][]byte, error) {
			return refInclusionProof(entries[start:end], index-start, ih), nil
		},
	}
	for _, v := range []struct {
		name  string
		hash  func(start, end uint64) []byte
		proof func(index, start, end uint64) ([][]byte, error)
	}{
		{"implementation's subtree API (testonly.Tree.SubtreeHashAt, SubtreeInclusionProof)", full.SubtreeHashAt, full.SubtreeInclusionProof},
		{"implementation (testonly.Tree over D[start:])", impl.hash, impl.proof},
		{"reference (refRootHash, refInclusionProof on crypto/sha256)", ref.hash, ref.proof},
	} {
		got, rows, err := subtreeHashVectorsDigest(v.hash)
		if err != nil || got != subtreeHashVectorsWant {
			c.fail("main vectors_test.go TestSubtreeHashVectors via %s: digest %s over %d rows, want %s (%v)", v.name, got, rows, subtreeHashVectorsWant, err)
		} else {
			c.svDigests++
		}
		c.svHashRows = rows
		start0 := 0
		counting := func(index, start, end uint64) ([][]byte, error) {
			if start == 0 {
				start0++
			}
			return v.proof(index, start, end)
		}
		got, rows, err = subtreeInclusionProofVectorsDigest(counting)
		if err != nil || got != subtreeInclusionProofVectorsWant {
			c.fail("main vectors_test.go TestSubtreeInclusionProofVectors via %s: digest %s over %d rows, want %s (%v)", v.name, got, rows, subtreeInclusionProofVectorsWant, err)
		} else {
			c.svDigests++
		}
		c.svProofRows, c.svStart0Rows = rows, start0
	}
	if want := int(subtreeVectorMax * (subtreeVectorMax + 1) / 2); c.svStart0Rows != want {
		c.fail("main vectors_test.go TestSubtreeInclusionProofVectors: %d start = 0 rows, want %d", c.svStart0Rows, want)
	}
}

// checkSubtreeVectorRows confirms, with the implementation's own functions,
// every start = 0 row of TestSubtreeInclusionProofVectors that the fixture
// lists (exactly subtreeVectorRows(), nothing more), and the size-130 tree:
// leaf hash, root (testonly.Tree.HashAt) and path
// (testonly.Tree.InclusionProof) over d[i] = i. checkSubtreeVectors ties the
// same functions to the published digest.
func (c *checker) checkSubtreeVectorRows(f *Fixture) {
	h := rfc6962.DefaultHasher
	entries := subtreeVectorEntries()
	tree := testonly.New(h)
	tree.AppendData(entries...)
	want := map[string]subtreeVectorRow{}
	for _, r := range subtreeVectorRows() {
		want[subtreeVectorCaseName(r)] = r
	}
	for _, in := range f.Inclusion {
		if !strings.HasPrefix(in.Name, pVectors+" TestSubtreeInclusionProofVectors") {
			continue
		}
		r, ok := want[in.Name]
		if !ok {
			c.fail("%s: not a row of subtreeVectorRows()", in.Name)
			continue
		}
		delete(want, in.Name)
		if in.LeafIndex != r.index || in.TreeSize != r.size {
			c.fail("%s: index/size %d/%d", in.Name, in.LeafIndex, in.TreeSize)
			continue
		}
		if in.LeafHash != hex.EncodeToString(tree.LeafHash(r.index)) || in.LeafHash != hex.EncodeToString(h.HashLeaf(entries[r.index])) {
			c.fail("%s: leaf hash is not HashLeaf(d[%d])", in.Name, r.index)
		}
		if in.Root != hex.EncodeToString(tree.HashAt(r.size)) {
			c.fail("%s: root is not testonly.Tree.HashAt(%d) over d[i] = i", in.Name, r.size)
		}
		p, err := tree.InclusionProof(r.index, r.size)
		if err != nil || !slices.EqualFunc(p, unhexList(c, in.Name, in.Path), bytes.Equal) {
			c.fail("%s: testonly.Tree.InclusionProof %x differs from the fixture path (%v)", in.Name, p, err)
		}
		if !in.Valid || in.UpstreamExpectation != "none" {
			c.fail("%s: must be valid with upstream_expectation none", in.Name)
		}
		c.svCases++
	}
	for name := range want {
		c.fail("missing fixture case %q", name)
	}
	found := false
	for _, t := range f.Trees {
		if t.Name != subtreeVectorTreeName {
			continue
		}
		found = true
		if t.TreeSize != subtreeVectorMax || t.Root != hex.EncodeToString(tree.Hash()) || len(t.LeafData) != len(entries) {
			c.fail("tree %q: size %d, root %s, %d leaves; want %d leaves d[i] = i with root %x", t.Name, t.TreeSize, t.Root, len(t.LeafData), subtreeVectorMax, tree.Hash())
			continue
		}
		for i, d := range t.LeafData {
			if d != hex.EncodeToString(entries[i]) {
				c.fail("tree %q: leaf_data[%d] = %s, want %x", t.Name, i, d, entries[i])
			}
		}
	}
	if !found {
		c.fail("missing tree %q", subtreeVectorTreeName)
	}
}

// testdataExpected pins how the pin's testdata/consistency differs from what
// the v0.0.2 code (TestVerifyConsistency, corruptConsistencyProof) asserts:
// the CHANGELOG's "consistency proofs from size1 = 0 to size2 != 0 now
// always fail" turned two expectations (and 0 to 0 with it), and added one
// probe.
var (
	testdataFlipped = map[string]bool{
		"consistency/additional/sizes-are-equal-zero-and-proof-is-empty.json": true,
		"consistency/additional/size1-is-zero-and-does-not-equal-size2.json":  true,
	}
	testdataAdded = map[string]bool{
		"consistency/additional/size1-is-zero-and-size2-is-not-zero.json": true,
	}
)

// checkUpstreamTestdata matches the pin's own JSON testdata, embedded from
// testdata/upstream: every testdata/inclusion file one for one against the
// inclusion cases materialized from the v0.0.2 literals; every
// testdata/consistency file against its fixture case; and the
// testdata/consistency files against the v0.0.2 code that generated them.
func (c *checker) checkUpstreamTestdata(f *Fixture) {
	key := func(a, b uint64, x, y []byte, path [][]byte) string {
		var sb strings.Builder
		fmt.Fprintf(&sb, "%d|%d|%x|%x", a, b, x, y)
		for _, p := range path {
			fmt.Fprintf(&sb, "|%x", p)
		}
		return sb.String()
	}

	// Inclusion.
	pool := map[string]int{}
	total := 0
	for _, in := range f.Inclusion {
		if strings.HasPrefix(in.Name, pVerify) {
			pool[key(in.LeafIndex, in.TreeSize, unhex(c, in.Name, in.LeafHash), unhex(c, in.Name, in.Root), unhexList(c, in.Name, in.Path))+fmt.Sprint(in.Valid)]++
			total++
		}
	}
	files, err := upstreamFiles("inclusion")
	if err != nil {
		c.fail("testdata/inclusion: %v", err)
	}
	c.mainFiles = len(files)
	for _, rel := range files {
		var p upstreamInclusionProbe
		if err := readUpstream(rel, &p); err != nil {
			c.fail("testdata/%s: %v", rel, err)
			continue
		}
		k := key(p.LeafIdx, p.TreeSize, p.LeafHash, p.Root, p.Proof) + fmt.Sprint(!p.WantError)
		if pool[k] == 0 {
			c.fail("testdata/%s (%q) has no matching fixture case", rel, p.Desc)
			continue
		}
		pool[k]--
		c.mainMatched++
	}
	if c.mainMatched != total {
		c.fail("testdata/inclusion: matched %d of %d fixture cases named %q", c.mainMatched, total, pVerify)
	}

	// Consistency: each file is its fixture case.
	byName := map[string]Consistency{}
	listed := 0
	for _, cc := range f.Consistency {
		if strings.HasPrefix(cc.Name, pTestdata+"/") {
			byName[cc.Name] = cc
			listed++
		}
	}
	files, err = upstreamFiles("consistency")
	if err != nil {
		c.fail("testdata/consistency: %v", err)
	}
	c.consFiles = len(files)
	probes := map[string]upstreamConsistencyProbe{}
	for _, rel := range files {
		var p upstreamConsistencyProbe
		if err := readUpstream(rel, &p); err != nil {
			c.fail("testdata/%s: %v", rel, err)
			continue
		}
		probes[rel] = p
		name := testdataConsistencyName(rel, p.Desc)
		cc, ok := byName[name]
		exp := map[bool]string{false: "valid", true: "invalid"}[p.WantError]
		switch {
		case !ok:
			c.fail("testdata/%s: no fixture case %q", rel, name)
		case cc.TreeSize1 != p.Size1 || cc.TreeSize2 != p.Size2 || cc.Root1 != hex.EncodeToString(p.Root1) || cc.Root2 != hex.EncodeToString(p.Root2) ||
			!slices.EqualFunc(unhexList(c, name, cc.Path), p.Proof, bytes.Equal) || cc.UpstreamExpectation != exp || cc.Subtrees != nil:
			c.fail("testdata/%s: fixture case %q differs from the file", rel, name)
		default:
			c.consFilesListed++
		}
	}
	if listed != len(files) {
		c.fail("testdata/consistency: %d files, %d fixture cases named %q", len(files), listed, pTestdata)
	}

	// Consistency: the v0.0.2 code regenerates the files.
	type v002 struct {
		desc    string
		wantErr bool
	}
	gen := map[string][]v002{}
	for i, p := range consistencyProofs {
		root1, root2 := roots[p.size1-1], roots[p.size2-1]
		k := key(p.size1, p.size2, root1, root2, p.proof)
		gen[k] = append(gen[k], v002{fmt.Sprintf("consistencyProofs[%d]", i), false})
		if len(p.proof) == 0 {
			continue
		}
		for _, pr := range corruptConsistencyProof(p.size1, p.size2, root1, root2, p.proof) {
			k := key(pr.size1, pr.size2, pr.root1, pr.root2, pr.proof)
			gen[k] = append(gen[k], v002{fmt.Sprintf("consistencyProofs[%d] %s", i, pr.desc), true})
		}
	}
	for i, t := range verifyConsistencyTests() {
		k := key(t.size1, t.size2, t.root1, t.root2, t.proof)
		gen[k] = append(gen[k], v002{fmt.Sprintf("TestVerifyConsistency row %d", i), t.wantErr})
	}
	flipped, added := map[string]bool{}, map[string]bool{}
	for _, rel := range files {
		p, ok := probes[rel]
		if !ok {
			continue
		}
		k := key(p.Size1, p.Size2, p.Root1, p.Root2, p.Proof)
		if len(gen[k]) == 0 {
			added[rel] = true
			continue
		}
		g := gen[k][0]
		gen[k] = gen[k][1:]
		if g.wantErr != p.WantError {
			flipped[rel] = true
			continue
		}
		c.consFilesRegenerated++
	}
	for _, rest := range gen {
		for _, g := range rest {
			c.fail("testdata/consistency: no file for the v0.0.2 probe %s", g.desc)
		}
	}
	if !reflect.DeepEqual(flipped, testdataFlipped) || !reflect.DeepEqual(added, testdataAdded) {
		c.fail("testdata/consistency against the v0.0.2 code: expectation changed in %v (pinned %v), added %v (pinned %v)", flipped, testdataFlipped, added, testdataAdded)
	}
	c.consFlipped, c.consAdded = len(flipped), len(added)
}
