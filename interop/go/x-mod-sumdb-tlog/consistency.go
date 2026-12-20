// Copyright (c) 2025-2026 Truestamp, Inc.
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause
// Contains, in case names, the TestTree leaf data format "leaf %d" and failure
// text "corrupt proof hash #%d" of golang.org/x/mod@v0.41.0
// sumdb/tlog/tlog_test.go (lines 66 and 209), and test names and line numbers
// of sumdb/client_test.go and sumdb/client.go, BSD-3-Clause, Copyright 2009 The
// Go Authors; see LICENSE-golang-x-mod and NOTICE.

package main

// The consistency section: tree proofs (RFC 9162 section 2.1.4), made with
// tlog.ProveTree and judged by tlog.CheckTree. consistencyCases derives the
// whole section from trees alone, so generate() runs it over the trees it
// builds from the upstream literals and verify() over the fixture's own trees,
// and the file must hold exactly what it gives. It holds:
//
//   - every tree proof over each sumdb client test tree, labeled by the
//     replayed client lookups (clientpath.go): "valid" where upstream requires
//     a lookup whose checkTrees authenticates that statement, else "none";
//     tc2's ProveTree(6, 5) is the proof of misbehavior client_test.go:134-138
//     records, every value of it published;
//   - the fork of TestClientFork: tc's tree of size 5 inside tc2's tree of
//     size 6 with that proof, which upstream requires the client to reject;
//   - TestTree (tlog_test.go:186-212): every ProveTree(n, m), 1 <= m <= n,
//     for sizes 1..testTreeProofMaxSize, which upstream requires CheckTree to
//     accept, and each upstream corruption p[k][0] ^= 1, which it requires
//     CheckTree to refuse;
//   - edge cases over the TestTree data, which upstream never asks about.

import (
	"fmt"
	"slices"
	"strings"

	"golang.org/x/mod/sumdb/tlog"
)

type Consistency struct {
	Name                string   `json:"name"`
	TreeSize1           int64    `json:"tree_size_1"`
	TreeSize2           int64    `json:"tree_size_2"`
	Root1               string   `json:"root_1"`
	Root2               string   `json:"root_2"`
	Path                []string `json:"path"`
	Valid               bool     `json:"valid"`
	RFC9162Valid        *bool    `json:"rfc9162_valid,omitempty"`
	UpstreamExpectation string   `json:"upstream_expectation"`
}

// consistencyEdgeMaxSize is our choice: the edge cases use TestTree sizes 1..8.
const consistencyEdgeMaxSize = 8

const (
	misbehaviorName = "published: sumdb/client_test.go:134-138 TestClientFork proof of misbehavior, ProveTree(6, 5) over tc2's records: tc2's TreeHash(5) (line 135) as tree_size_1 5 in tc2's tree_size 6 (line 130), path lines 136-138; every value is published"
	forkName        = "published: sumdb/client_test.go:111-139 TestClientFork, the fork: tc's tree_size 5 (line 123) as tree_size_1 5 in tc2's tree_size 6 (line 130), with the proof of misbehavior ProveTree(6, 5) recorded at lines 136-138; every value is published"
)

// consistencyClientTrees names the sumdb client test trees whose every tree
// proof the section holds, in order, with the prefix of their case names.
func consistencyClientTrees() [][2]string {
	pub := publishedTrees()
	return [][2]string{
		{clientStartTreeName, "generated: ProveTree over client_test.go:306 newTestClient signTree(1),"},
		{clientTree2Name, "generated: ProveTree over client_test.go:400 newTestClient signTree(2),"},
		{clientTree3Name, "generated: ProveTree over client_test.go:400 newTestClient signTree(3),"},
		{pub[0].name, "generated: ProveTree over published client_test.go TestClientFork tree_size 4 (newTestClient),"},
		{pub[1].name, "generated: ProveTree over published client_test.go TestClientFork tc old database,"},
		{pub[2].name, "generated: ProveTree over published client_test.go TestClientFork tc2 tree_size 5,"},
		{pub[3].name, "generated: ProveTree over published client_test.go TestClientFork tc2 new database,"},
		{unauthTreeName, "generated: ProveTree over client_test.go:192-239 TestRejectUnauthenticatedLines tree_size 5,"},
	}
}

// treeOf is a fixture tree's root, and the stored hashes tlog writes for its
// leaf hashes.
func treeOf(byName map[string]Tree, name string) (Tree, tlog.Hash, storage, error) {
	t, ok := byName[name]
	if !ok {
		return t, tlog.Hash{}, nil, fmt.Errorf("no tree %q", name)
	}
	root, err := parseHex(t.Root)
	if err != nil {
		return t, root, nil, fmt.Errorf("tree %q: %v", name, err)
	}
	leaves := make([]tlog.Hash, len(t.LeafHashes))
	for i, x := range t.LeafHashes {
		if leaves[i], err = parseHex(x); err != nil {
			return t, root, nil, fmt.Errorf("tree %q: %v", name, err)
		}
	}
	if int64(len(leaves)) != t.TreeSize {
		return t, root, nil, fmt.Errorf("tree %q: %d leaf hashes for tree_size %d", name, len(leaves), t.TreeSize)
	}
	s, err := fromLeafHashes(leaves)
	return t, root, s, err
}

// treeProofCase is one consistency case, with tlog.CheckTree's verdict.
func treeProofCase(name string, n1, n2 int64, r1, r2 tlog.Hash, p tlog.TreeProof, expectation string) Consistency {
	return Consistency{
		Name:                name,
		TreeSize1:           n1,
		TreeSize2:           n2,
		Root1:               hx(r1),
		Root2:               hx(r2),
		Path:                pathHex(tlog.RecordProof(p)),
		Valid:               tlog.CheckTree(p, n2, r2, n1, r1) == nil,
		UpstreamExpectation: expectation,
	}
}

// publishedMisbehaviorProof is client_test.go:136-138.
func publishedMisbehaviorProof() tlog.TreeProof {
	return tlog.TreeProof{mustB64(forkProof0B64), mustB64(forkProof1B64), mustB64(forkProof2B64)}
}

// consistencyCases derives the consistency section from the trees in byName
// (each tree's leaf hashes and root) and the replayed client lookups.
func consistencyCases(byName map[string]Tree, v clientVerdicts) ([]Consistency, error) {
	var out []Consistency

	// Every tree proof over each client tree.
	published := publishedMisbehaviorProof()
	for _, ct := range consistencyClientTrees() {
		t, root, s, err := treeOf(byName, ct[0])
		if err != nil {
			return nil, err
		}
		for m := int64(1); m <= t.TreeSize; m++ {
			r1, err := tlog.TreeHash(m, s)
			if err != nil {
				return nil, err
			}
			p, err := tlog.ProveTree(t.TreeSize, m, s)
			if err != nil {
				return nil, fmt.Errorf("ProveTree(%d, %d) over %q: %v", t.TreeSize, m, ct[0], err)
			}
			e, where := v.treeExpectation(treeStatement{m, r1, t.TreeSize, root})
			name := fmt.Sprintf("%s tree_size_1 %d tree_size_2 %d, ProveTree path", ct[1], m, t.TreeSize)
			if m == 5 && t.TreeSize == 6 && r1 == mustB64(forkTc2Tree5RootB64) && root == mustB64(forkNewTree6RootB64) && slices.Equal(p, published) {
				name = misbehaviorName
			}
			if e != "none" {
				name += treeAssertionSuffix(e, where)
			}
			out = append(out, treeProofCase(name, m, t.TreeSize, r1, root, p, e))
		}
	}

	// The fork: tc's tree of size 5 inside tc2's tree of size 6.
	pub := publishedTrees()
	old, oldRoot, _, err := treeOf(byName, pub[1].name)
	if err != nil {
		return nil, err
	}
	nw, newRoot, s, err := treeOf(byName, pub[3].name)
	if err != nil {
		return nil, err
	}
	p, err := tlog.ProveTree(nw.TreeSize, old.TreeSize, s)
	if err != nil {
		return nil, err
	}
	e, where := v.treeExpectation(treeStatement{old.TreeSize, oldRoot, nw.TreeSize, newRoot})
	if e != "invalid" {
		return nil, fmt.Errorf("the replayed client gives %q for the fork of TestClientFork, upstream requires ErrSecurity", e)
	}
	out = append(out, treeProofCase(forkName+treeAssertionSuffix(e, where), old.TreeSize, nw.TreeSize, oldRoot, newRoot, p, e))

	// TestTree, sizes 1..testTreeProofMaxSize, from the fixture's size 100 tree.
	big, _, bigStore, err := treeOf(byName, testTreeName(testTreeMaxSize))
	if err != nil {
		return nil, err
	}
	roots := make([]tlog.Hash, big.TreeSize+1)
	for n := range roots {
		if roots[n], err = tlog.TreeHash(int64(n), bigStore); err != nil {
			return nil, err
		}
	}
	proofs := map[[2]int64]tlog.TreeProof{}
	prove := func(n, m int64) (tlog.TreeProof, error) {
		if p, ok := proofs[[2]int64{n, m}]; ok {
			return p, nil
		}
		s, err := fromLeafHashes(mustLeaves(big)[:n])
		if err != nil {
			return nil, err
		}
		p, err := tlog.ProveTree(n, m, s)
		if err != nil {
			return nil, fmt.Errorf("ProveTree(%d, %d): %v", n, m, err)
		}
		proofs[[2]int64{n, m}] = p
		return p, nil
	}
	for n := int64(1); n <= testTreeProofMaxSize; n++ {
		for m := int64(1); m <= n; m++ {
			p, err := prove(n, m)
			if err != nil {
				return nil, err
			}
			out = append(out, treeProofCase(
				fmt.Sprintf("%s tree_size_1 %d tree_size_2 %d, ProveTree path (tlog.CheckTree must accept it, tlog_test.go:199-205)", testTreeCasePrefix, m, n),
				m, n, roots[m], roots[n], p, "valid"))
			// Upstream corruption, tlog_test.go:206-212, applied to a copy.
			for k := range p {
				q := slices.Clone(p)
				q[k][0] ^= 1
				out = append(out, treeProofCase(
					fmt.Sprintf("%s tree_size_1 %d tree_size_2 %d, upstream corruption \"corrupt proof hash #%d\" (p[%d][0] ^= 1, tlog_test.go:207)", testTreeCasePrefix, m, n, k, k),
					m, n, roots[m], roots[n], q, "invalid"))
			}
		}
	}

	edges, err := consistencyEdges(roots, mustLeaves(big), prove)
	if err != nil {
		return nil, err
	}
	return append(out, edges...), nil
}

// mustLeaves is a tree's leaf hashes, which treeOf has already parsed.
func mustLeaves(t Tree) []tlog.Hash {
	out := make([]tlog.Hash, len(t.LeafHashes))
	for i, x := range t.LeafHashes {
		out[i], _ = parseHex(x)
	}
	return out
}

const consistencyEdgeTag = `edge "`

// consistencyEdges are the refusals upstream never asks CheckTree about, over
// the TestTree data for sizes 1..consistencyEdgeMaxSize: roots[n] is
// TreeHash(n), seq[n] RecordHash("leaf n").
func consistencyEdges(roots, seq []tlog.Hash, prove func(n, m int64) (tlog.TreeProof, error)) ([]Consistency, error) {
	var out []Consistency
	add := func(kind, name string, n1, n2 int64, r1, r2 tlog.Hash, p tlog.TreeProof) {
		c := treeProofCase("generated: "+consistencyEdgeTag+kind+`": `+name, n1, n2, r1, r2, p, "none")
		if c.Valid {
			c.Name += fmt.Sprintf("; accepted all the same: the nodes combine for tree_size_2 %d exactly as for the proof's own", n2)
		}
		out = append(out, c)
	}
	tt := func(m, n int64) string { return fmt.Sprintf(`TestTree "leaf %%d" ProveTree(%d, %d)`, n, m) }
	// pairs runs f over every 1 <= m < n <= consistencyEdgeMaxSize with ProveTree(n, m).
	pairs := func(f func(m, n int64, p tlog.TreeProof)) error {
		for n := int64(2); n <= consistencyEdgeMaxSize; n++ {
			for m := int64(1); m < n; m++ {
				p, err := prove(n, m)
				if err != nil {
					return err
				}
				f(m, n, p)
			}
		}
		return nil
	}
	steps := []func() error{
		func() error {
			return pairs(func(m, n int64, p tlog.TreeProof) {
				add("last node dropped", fmt.Sprintf("%s with its last (top) node dropped, roots TreeHash(%d) and TreeHash(%d)", tt(m, n), m, n),
					m, n, roots[m], roots[n], p[:len(p)-1])
			})
		},
		func() error {
			return pairs(func(m, n int64, p tlog.TreeProof) {
				if len(p) >= 2 {
					add("first node dropped", fmt.Sprintf("%s with its first node dropped, roots TreeHash(%d) and TreeHash(%d)", tt(m, n), m, n),
						m, n, roots[m], roots[n], slices.Clone(p[1:]))
				}
			})
		},
		func() error {
			return pairs(func(m, n int64, p tlog.TreeProof) {
				add("node added on top", fmt.Sprintf(`%s with RecordHash("leaf %d") appended, roots TreeHash(%d) and TreeHash(%d)`, tt(m, n), n, m, n),
					m, n, roots[m], roots[n], append(slices.Clone(p), seq[n]))
			})
		},
		func() error {
			return pairs(func(m, n int64, p tlog.TreeProof) {
				if m&(m-1) == 0 {
					add("old root prepended", fmt.Sprintf("%s with the old root TreeHash(%d) prepended, which RFC 9162 leaves out for a power-of-two tree_size_1, roots TreeHash(%d) and TreeHash(%d)", tt(m, n), m, m, n),
						m, n, roots[m], roots[n], append(tlog.TreeProof{roots[m]}, p...))
				}
			})
		},
		func() error {
			return pairs(func(m, n int64, p tlog.TreeProof) {
				if len(p) >= 2 && p[0] != p[1] {
					q := slices.Clone(p)
					q[0], q[1] = q[1], q[0]
					add("first two nodes swapped", fmt.Sprintf("%s with its first two nodes swapped, roots TreeHash(%d) and TreeHash(%d)", tt(m, n), m, n),
						m, n, roots[m], roots[n], q)
				}
			})
		},
		func() error {
			return pairs(func(m, n int64, p tlog.TreeProof) {
				if m >= 2 {
					add("tree_size_1 one less", fmt.Sprintf("%s and its roots TreeHash(%d) and TreeHash(%d), tree_size_1 set to %d", tt(m, n), m, n, m-1),
						m-1, n, roots[m], roots[n], p)
				}
			})
		},
		func() error {
			return pairs(func(m, n int64, p tlog.TreeProof) {
				if m+1 < n {
					add("tree_size_1 one more", fmt.Sprintf("%s and its roots TreeHash(%d) and TreeHash(%d), tree_size_1 set to %d", tt(m, n), m, n, m+1),
						m+1, n, roots[m], roots[n], p)
				}
			})
		},
		func() error {
			return pairs(func(m, n int64, p tlog.TreeProof) {
				if n-1 > m {
					add("tree_size_2 one less", fmt.Sprintf("%s and its roots TreeHash(%d) and TreeHash(%d), tree_size_2 set to %d", tt(m, n), m, n, n-1),
						m, n-1, roots[m], roots[n], p)
				}
			})
		},
		func() error {
			return pairs(func(m, n int64, p tlog.TreeProof) {
				add("tree_size_2 one more", fmt.Sprintf("%s and its roots TreeHash(%d) and TreeHash(%d), tree_size_2 set to %d", tt(m, n), m, n, n+1),
					m, n+1, roots[m], roots[n], p)
			})
		},
		func() error {
			return pairs(func(m, n int64, p tlog.TreeProof) {
				add("wrong old root", fmt.Sprintf("%s and its new root TreeHash(%d), with the old root TreeHash(%d)", tt(m, n), n, m+1),
					m, n, roots[m+1], roots[n], p)
			})
		},
		func() error {
			return pairs(func(m, n int64, p tlog.TreeProof) {
				add("tree_size_1 above tree_size_2", fmt.Sprintf("%s with the sizes and the roots swapped: tree_size_1 %d, root_1 TreeHash(%d), tree_size_2 %d, root_2 TreeHash(%d)", tt(m, n), n, n, m, m),
					n, m, roots[n], roots[m], p)
			})
		},
		func() error {
			return pairs(func(m, n int64, p tlog.TreeProof) {
				add("tree_size_1 0", fmt.Sprintf("%s and its roots TreeHash(%d) and TreeHash(%d), tree_size_1 set to 0", tt(m, n), m, n),
					0, n, roots[m], roots[n], p)
			})
		},
		func() error {
			for n := int64(1); n <= consistencyEdgeMaxSize; n++ {
				add("tree_size_1 0", fmt.Sprintf(`from the empty tree: tree_size_1 0 with root_1 TreeHash(0) = SHA-256(""), an empty path, and TestTree "leaf %%d" tree_size_2 %d with root_2 TreeHash(%d)`, n, n),
					0, n, roots[0], roots[n], tlog.TreeProof{})
			}
			add("tree_size_1 0", `from the empty tree to itself: both sizes 0, both roots TreeHash(0) = SHA-256(""), an empty path`,
				0, 0, roots[0], roots[0], tlog.TreeProof{})
			return nil
		},
		func() error {
			for n := int64(1); n <= consistencyEdgeMaxSize; n++ {
				add("equal sizes, a node", fmt.Sprintf(`TestTree "leaf %%d" tree_size_1 and tree_size_2 %d, both roots TreeHash(%d), and the path [TreeHash(%d)] where ProveTree(%d, %d) is empty`, n, n, n, n, n),
					n, n, roots[n], roots[n], tlog.TreeProof{roots[n]})
			}
			return nil
		},
		func() error {
			for n := int64(1); n <= consistencyEdgeMaxSize; n++ {
				add("equal sizes, different roots", fmt.Sprintf(`TestTree "leaf %%d" tree_size_1 and tree_size_2 %d, the empty path of ProveTree(%d, %d), root_1 TreeHash(%d) and root_2 TreeHash(%d)`, n, n, n, n, n+1),
					n, n, roots[n], roots[n+1], tlog.TreeProof{})
			}
			return nil
		},
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func rfcTreeDeviation(c Consistency) string {
	return fmt.Sprintf("%s: tlog.CheckTree returns valid=%v, RFC 9162 section 2.1.4.2 gives %v", c.Name, c.Valid, *c.RFC9162Valid)
}

func consistencyDiscrepancies(c Consistency) []string {
	var out []string
	switch {
	case c.UpstreamExpectation == "valid" && !c.Valid:
		out = append(out, fmt.Sprintf("%s: upstream expects valid, tlog.CheckTree rejects it", c.Name))
	case c.UpstreamExpectation == "invalid" && c.Valid:
		out = append(out, fmt.Sprintf("%s: upstream expects invalid, tlog.CheckTree accepts it", c.Name))
	}
	if c.RFC9162Valid != nil {
		out = append(out, rfcTreeDeviation(c))
	}
	return out
}

// matchTreeStatements requires every consistency statement the replayed
// client lookups settle to have exactly one case.
func matchTreeStatements(cs []Consistency, v clientVerdicts) error {
	for _, list := range []map[treeStatement][]string{v.treeValid, v.treeInvalid} {
		for k := range list {
			n := 0
			for _, c := range cs {
				if c.TreeSize1 == k.n1 && c.Root1 == hx(k.h1) && c.TreeSize2 == k.n2 && c.Root2 == hx(k.h2) {
					n++
				}
			}
			if n != 1 {
				return fmt.Errorf("the client tree statement %d %s in %d %s has %d consistency cases, want 1", k.n1, hx(k.h1), k.n2, hx(k.h2), n)
			}
		}
	}
	return nil
}

// checkConsistency checks the consistency section: each case's verdict with
// tlog.CheckTree, and the whole section against its derivation from the
// fixture's own trees and the client lookups replayed over them (derived is
// nil when the trees or the replay failed, which is reported elsewhere).
func checkConsistency(c *checker, f *Fixture, derived []Consistency, counts map[string]int) []string {
	var discrepancies []string
	for _, in := range f.Consistency {
		r1, err1 := parseHex(in.Root1)
		r2, err2 := parseHex(in.Root2)
		if err1 != nil || err2 != nil {
			c.fail("consistency %q: bad root_1 or root_2", in.Name)
			continue
		}
		if in.Path == nil {
			c.fail("consistency %q: path is null", in.Name)
			continue
		}
		var p tlog.TreeProof
		bad := false
		for _, s := range in.Path {
			h, err := parseHex(s)
			if err != nil {
				c.fail("consistency %q: %v", in.Name, err)
				bad = true
				break
			}
			p = append(p, h)
		}
		if bad {
			continue
		}
		switch in.UpstreamExpectation {
		case "valid", "invalid", "none":
		default:
			c.fail("consistency %q: upstream_expectation %q", in.Name, in.UpstreamExpectation)
			continue
		}
		if !treeReturns(in.TreeSize2, in.TreeSize1, len(p)) {
			c.fail("consistency %q: tree_size_2 %d is above 2^62, where tlog.CheckTree does not return (maxpow2, sumdb/tlog/tlog.go:70-78)", in.Name, in.TreeSize2)
			continue
		}
		if got := tlog.CheckTree(p, in.TreeSize2, r2, in.TreeSize1, r1) == nil; got != in.Valid {
			c.fail("consistency %q: tlog.CheckTree valid=%v, fixture has valid=%v", in.Name, got, in.Valid)
			continue
		}
		discrepancies = append(discrepancies, consistencyDiscrepancies(in)...)
		if in.Valid {
			counts["consistency_valid"]++
		} else {
			counts["consistency_invalid"]++
		}
		kind := entryKind(in.Name)
		counts["consistency_"+kind]++
		counts[kind]++
		if strings.Contains(in.Name, consistencyEdgeTag) {
			counts["consistency_edge"]++
			// Only a changed tree_size_2 can leave the path's shape, and so
			// the verdict, as it was (see sources.go, notes).
			if in.Valid {
				counts["consistency_edge_valid"]++
				if !strings.Contains(in.Name, `edge "tree_size_2 one `) {
					c.fail("consistency edge case %q: tlog.CheckTree accepts it", in.Name)
				}
			}
		}
		if in.UpstreamExpectation != "none" && !strings.HasPrefix(in.Name, testTreeCasePrefix) {
			counts["consistency_client_"+in.UpstreamExpectation]++
		}
		c.ok()
	}

	// The whole section, re-derived from the fixture's trees with tlog.
	if derived != nil {
		if len(derived) != len(f.Consistency) {
			c.fail("consistency: the fixture has %d cases, the derivation from its trees %d", len(f.Consistency), len(derived))
		} else {
			for i, w := range derived {
				g := f.Consistency[i]
				if g.Name != w.Name || g.TreeSize1 != w.TreeSize1 || g.TreeSize2 != w.TreeSize2 || g.Root1 != w.Root1 || g.Root2 != w.Root2 ||
					!slices.Equal(g.Path, w.Path) || g.Valid != w.Valid || g.UpstreamExpectation != w.UpstreamExpectation {
					c.fail("consistency case %d %q differs from its derivation from the fixture's trees %q", i, g.Name, w.Name)
					continue
				}
				counts["consistency_derived"]++
			}
		}
	}

	// The two published cases carry the published proof.
	published := pathHex(tlog.RecordProof(publishedMisbehaviorProof()))
	for _, in := range f.Consistency {
		if strings.HasPrefix(in.Name, misbehaviorName) || strings.HasPrefix(in.Name, forkName) {
			counts["consistency_published_proof"]++
			if !slices.Equal(in.Path, published) {
				c.fail("consistency %q: path is not the proof recorded at sumdb/client_test.go:136-138", in.Name)
			}
		}
	}
	if counts["consistency_published_proof"] != 2 {
		c.fail("consistency: %d cases carry the proof of misbehavior, want 2", counts["consistency_published_proof"])
	}
	return discrepancies
}
