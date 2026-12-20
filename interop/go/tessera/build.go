// Copyright (c) 2025-2026 Truestamp, Inc.
// SPDX-License-Identifier: Apache-2.0
//
// Contains test logic transcribed from github.com/transparency-dev/tessera at
// v1.0.3-0.20261216093414-6233b32447b0 (Apache-2.0, Copyright Google LLC):
// client/client_test.go:85-107 (fetchCheckpointShim) and :109-199
// (TestCheckLogStateTracker, its "Consistent" case). The upstream license is
// vendored as LICENSE-tessera; see NOTICE.

package main

// build assembles the fixture: Tessera's published test log, and generated
// logs of u64be leaves whose sizes put partial tiles at levels 0, 1 and 2 and
// cross tile boundaries. Every accepted proof is built by client.ProofBuilder
// from the log's hash tiles; every verdict is transparency-dev/merkle's
// proof.VerifyInclusion or proof.VerifyConsistency. The refused cases are
// those proofs corrupted.

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/transparency-dev/merkle/compact"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/tessera"
	"github.com/transparency-dev/tessera/client"
	"github.com/truestamp/truestamp-merkle-ex/interop/go/ours"
	"golang.org/x/mod/sumdb/note"
)

type HashCheck struct {
	Name     string  `json:"name"`
	Kind     string  `json:"kind"`
	InputHex *string `json:"input_hex,omitempty"`
	Left     *string `json:"left,omitempty"`
	Right    *string `json:"right,omitempty"`
	Hash     string  `json:"hash"`
}

type LeafDataRule struct {
	Encoding string `json:"encoding"`
	First    uint64 `json:"first"`
}

// Tree lists leaf_data and leaf_hashes (the published log), or gives a
// leaf_data_rule with both null (the generated logs).
type Tree struct {
	Name         string        `json:"name"`
	LeafData     []string      `json:"leaf_data"`
	LeafHashes   []string      `json:"leaf_hashes"`
	LeafDataRule *LeafDataRule `json:"leaf_data_rule"`
	TreeSize     uint64        `json:"tree_size"`
	Root         string        `json:"root"`
}

// Subtree is [level, index], the 2^level leaves from index * 2^level.
type Subtree = ours.Subtree

type Inclusion struct {
	Name      string   `json:"name"`
	LeafHash  string   `json:"leaf_hash"`
	LeafIndex uint64   `json:"leaf_index"`
	TreeSize  uint64   `json:"tree_size"`
	Path      []string `json:"path"`
	Root      string   `json:"root"`
	Valid     bool     `json:"valid"`
	// RFC9162Valid is present only where Valid differs from RFC 9162 section
	// 2.1.3.2 (ours.RFC9162.VerifyInclusionHashes). No case in this file needs it.
	RFC9162Valid        *bool  `json:"rfc9162_valid,omitempty"`
	UpstreamExpectation string `json:"upstream_expectation"`
	// Subtrees, on the proofs ProofBuilder built: proof.Inclusion's node IDs.
	Subtrees *[]Subtree `json:"subtrees,omitempty"`
}

type Consistency struct {
	Name      string   `json:"name"`
	TreeSize1 uint64   `json:"tree_size_1"`
	TreeSize2 uint64   `json:"tree_size_2"`
	Root1     string   `json:"root_1"`
	Root2     string   `json:"root_2"`
	Path      []string `json:"path"`
	Valid     bool     `json:"valid"`
	// RFC9162Valid is present only where Valid differs from RFC 9162 section
	// 2.1.4.2 (ours.RFC9162.VerifyConsistencyHashes): equal sizes with an empty path
	// and two equal roots that are not 32 bytes.
	RFC9162Valid        *bool  `json:"rfc9162_valid,omitempty"`
	UpstreamExpectation string `json:"upstream_expectation"`
	// Subtrees, on the proofs ProofBuilder built: proof.Consistency's node IDs.
	Subtrees *[]Subtree `json:"subtrees,omitempty"`
}

type Fixture struct {
	Implementation string        `json:"implementation"`
	Version        string        `json:"version"`
	License        string        `json:"license"`
	Sources        []string      `json:"sources"`
	EmptyRoot      *string       `json:"empty_root"`
	HashChecks     []HashCheck   `json:"hash_checks"`
	Trees          []Tree        `json:"trees"`
	Inclusion      []Inclusion   `json:"inclusion"`
	Consistency    []Consistency `json:"consistency"`
	Deviations     []string      `json:"deviations"`
	Discrepancies  []string      `json:"discrepancies"`
	Notes          string        `json:"notes"`
}

// The generated logs: leaf i is the 8-byte big-endian i, and every log is a
// prefix of the largest. Their sizes put partial tiles at level 0 (1 to 20,
// 255, 257, 511, 513, 65535, 65537, 70000), at level 1 (256 to 513, 65535,
// 65537, 70000) and at level 2 (65536 to 70000), and cross the tile
// boundaries at 256, 512, 65536.
const genEncoding = "u64be"

var genSizes = []uint64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
	255, 256, 257, 511, 512, 513, 65535, 65536, 65537, 70000}

// smallSize is the largest generated size whose every proof is in the file.
const smallSize = 20

func u64be(i uint64) []byte { return binary.BigEndian.AppendUint64(nil, i) }

type generatedSet struct {
	leafHashes [][]byte
	ref        *ours.RFCTree
	logs       map[uint64]*tileLog
}

var (
	generatedOnce sync.Once
	generatedVal  *generatedSet
	generatedErr  error
)

func generated() (*generatedSet, error) {
	generatedOnce.Do(func() {
		big := genSizes[len(genSizes)-1]
		g := &generatedSet{leafHashes: make([][]byte, big), logs: map[uint64]*tileLog{}}
		for i := range big {
			g.leafHashes[i] = tessera.NewEntry(u64be(i)).LeafHash()
		}
		g.ref = ours.RFC9162.Tree(g.leafHashes)
		for _, n := range genSizes {
			l, err := integrate(g.leafHashes[:n])
			if err != nil {
				generatedErr = fmt.Errorf("integrate %d: %v", n, err)
				return
			}
			g.logs[n] = l
		}
		generatedVal = g
	})
	return generatedVal, generatedErr
}

// pickIndexes is the leaf indexes proved in a generated tree larger than
// smallSize: the ends, the tile boundaries and their neighbours, and the
// middle.
func pickIndexes(n uint64) []uint64 {
	cands := []uint64{0, 1, 2, 127, 128, 254, 255, 256, 257, 511, 512, 513, 65279, 65280, 65535, 65536, 65537, 69887, 69888, n / 2}
	for _, back := range []uint64{257, 256, 255, 2, 1} {
		if n >= back {
			cands = append(cands, n-back)
		}
	}
	return keep(cands, 0, n-1)
}

// pickSizes1 is the first sizes proved consistent with a generated tree of n
// larger than smallSize.
func pickSizes1(n uint64) []uint64 {
	cands := []uint64{1, 2, 3, 127, 128, 255, 256, 257, 511, 512, 513, 65535, 65536, 65537, n / 2, n}
	for _, back := range []uint64{256, 255, 1} {
		if n > back {
			cands = append(cands, n-back)
		}
	}
	return keep(cands, 1, n)
}

func keep(cands []uint64, lo, hi uint64) []uint64 {
	var out []uint64
	for _, c := range cands {
		if c >= lo && c <= hi {
			out = append(out, c)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// treeCtx is one tree the cases are built over.
type treeCtx struct {
	prefix     string // "published" or "generated"
	label      string // names the tree in case names
	size       uint64
	leafHashes [][]byte // at least size of them
	rootOf     func(m uint64) []byte
	tiles      map[string][]byte // served to ProofBuilder
	ref        *ours.RFCTree
	small      bool // two corruptions per accepted case, not one
}

type builder struct {
	f          *Fixture
	still      int // corruptions that still verify
	equalSizes int // cases of equalSizesDeviation
	tracker    map[[2]uint64][][]byte
	kindsInc   map[string]bool
	kindsCon   map[string]bool
}

func build() (*Fixture, error) {
	pl, err := published()
	if err != nil {
		return nil, err
	}
	g, err := generated()
	if err != nil {
		return nil, err
	}
	empty := x(hasher.EmptyRoot())
	b := &builder{
		f: &Fixture{
			Implementation: implModule,
			Version:        implVersion,
			License:        implLicense,
			Sources:        sources(),
			EmptyRoot:      &empty,
			HashChecks:     []HashCheck{},
			Trees:          []Tree{},
			Inclusion:      []Inclusion{},
			Consistency:    []Consistency{},
			Deviations:     []string{},
			Discrepancies:  []string{},
		},
		kindsInc: unused(inclusionKinds),
		kindsCon: unused(consistencyKinds),
	}
	if got := x(pl.checkpoints[0].Hash); got != empty {
		return nil, fmt.Errorf("checkpoint.0 root %s is not the empty root %s", got, empty)
	}
	if l, err := integrate(nil); err != nil {
		return nil, fmt.Errorf("integration of no leaves: %v", err)
	} else if x(l.root) != empty {
		return nil, fmt.Errorf("integration of no leaves: root %x", l.root)
	}
	if b.tracker, err = trackerProofs(pl); err != nil {
		return nil, err
	}

	// The published log.
	n := uint64(len(pl.entries))
	for i, e := range pl.entries {
		in := x(e)
		b.f.HashChecks = append(b.f.HashChecks, HashCheck{
			Name:     fmt.Sprintf("published: testdata/log/tile/entries/000.p/%d entry %d %q (build_log.sh:20): its leaf hash is hash %d of testdata/log/tile/0/000.p/%d", n, i, e, i, n),
			Kind:     "leaf",
			InputHex: &in,
			Hash:     x(pl.leafHashes[i]),
		})
	}
	for size := uint64(0); size <= n; size++ {
		t := Tree{
			Name:       fmt.Sprintf("published: testdata/log/checkpoint.%d (signed by %s): root of build_log.sh's first %d entries", size, testOrigin, size),
			LeafData:   xs(pl.entries[:size]),
			LeafHashes: xs(pl.leafHashes[:size]),
			TreeSize:   size,
			Root:       x(pl.checkpoints[size].Hash),
		}
		if size > 0 {
			t.Name += fmt.Sprintf("; tile tile/0/000.p/%d", size)
		}
		b.f.Trees = append(b.f.Trees, t)
	}
	pref := ours.RFC9162.Tree(pl.leafHashes)
	for size := uint64(1); size <= n; size++ {
		t := &treeCtx{
			prefix: "published", label: fmt.Sprintf("testdata/log checkpoint.%d", size), size: size,
			leafHashes: pl.leafHashes, rootOf: func(m uint64) []byte { return pl.checkpoints[m].Hash },
			tiles: pl.tiles, ref: pref, small: true,
		}
		if err := b.cases(t, seq(0, size-1), seq(1, size)); err != nil {
			return nil, err
		}
		// From size 0: ProofBuilder will not build it, and VerifyConsistency refuses it.
		pb, _, err := proofBuilder(size, pl.tiles)
		if err != nil {
			return nil, err
		}
		if _, err := pb.ConsistencyProof(context.Background(), 0, size); err == nil {
			return nil, fmt.Errorf("ProofBuilder.ConsistencyProof(0, %d) built a proof", size)
		}
		b.consistency(Consistency{
			Name:      fmt.Sprintf("generated: from size 0, testdata/log checkpoint.0 (the empty root) to checkpoint.%d, the empty path: ProofBuilder.ConsistencyProof(0, %d) refuses to build it, and LogStateTracker asks for no proof from size 0", size, size),
			TreeSize1: 0, TreeSize2: size, Root1: x(pl.checkpoints[0].Hash), Root2: x(pl.checkpoints[size].Hash), Path: []string{},
		})
	}
	if err := b.typed(pl); err != nil {
		return nil, err
	}
	if b.equalSizes > 0 {
		b.f.Deviations = []string{equalSizesDeviation}
	}

	// The generated logs.
	for _, size := range genSizes {
		l := g.logs[size]
		b.f.Trees = append(b.f.Trees, Tree{
			Name:         fmt.Sprintf("generated: %d leaves, leaf i the 8-byte big-endian i; root and tiles by Tessera's integration; tiles: %s", size, describeTiles(l)),
			LeafDataRule: &LeafDataRule{Encoding: genEncoding, First: 0},
			TreeSize:     size,
			Root:         x(l.root),
		})
		t := &treeCtx{
			prefix: "generated", label: fmt.Sprintf("u64be tree of %d", size), size: size,
			leafHashes: g.leafHashes, rootOf: func(m uint64) []byte { return g.ref.MTH(0, m) },
			tiles: l.tiles, ref: g.ref, small: size <= smallSize,
		}
		indexes, sizes1 := seq(0, size-1), seq(1, size)
		if size > smallSize {
			indexes, sizes1 = pickIndexes(size), pickSizes1(size)
		}
		if err := b.cases(t, indexes, sizes1); err != nil {
			return nil, err
		}
	}

	for _, kinds := range []map[string]bool{b.kindsInc, b.kindsCon} {
		for k, used := range kinds {
			if !used {
				return nil, fmt.Errorf("corruption %q is used by no case", k)
			}
		}
	}
	b.f.Notes = notes(b)
	return b.f, nil
}

// equalSizesDeviation is the one place merkle's verdict is not RFC 9162's over
// SHA-256 values, recorded in deviations when a case shows it.
const equalSizesDeviation = "transparency-dev/merkle@" + merkleVersion + " proof/verify.go:156-160 (RootFromConsistencyProof, behind VerifyConsistency at :112-118): for equal sizes with the empty proof it returns root1 without the 32-byte check that every other path makes (:206-208 for root1, :92-94 for a leaf hash, :43-51 for proof nodes), so VerifyConsistency accepts any two equal byte strings as the roots, of any length, the empty string included. RFC 9162 section 2.1.4.2 covers only 0 < first < second; a root that is not 32 bytes is no SHA-256 tree head, and truestamp_merkle refuses one, so those cases here carry rfc9162_valid false. A Tessera client does not reach it: LogStateTracker.Update returns before verifying when the new checkpoint is not larger (client/client.go:398-400). Nor does formats/log's Checkpoint.Unmarshal check a root's length (log/checkpoint.go:68-71)."

// typed adds cases over checkpoint.7 whose hashes are not 32 bytes: what a
// verifier of SHA-256 values must refuse, though the bare RFC 9162 loop over
// byte strings would get some of them through. merkle refuses all but two
// (equalSizesDeviation).
func (b *builder) typed(pl *publishedLog) error {
	const n, i, m = 7, 3, 6
	ctx := context.Background()
	pb, _, err := proofBuilder(n, pl.tiles)
	if err != nil {
		return err
	}
	path, err := pb.InclusionProof(ctx, i)
	if err != nil {
		return err
	}
	cpath, err := pb.ConsistencyProof(ctx, m, n)
	if err != nil {
		return err
	}
	cpath4, err := pb.ConsistencyProof(ctx, 4, n)
	if err != nil {
		return err
	}
	leaf, root, root4, root6 := pl.leafHashes[i], pl.checkpoints[n].Hash, pl.checkpoints[4].Hash, pl.checkpoints[m].Hash
	cut := func(h []byte) []byte { return h[:len(h)-1] }
	label := fmt.Sprintf("generated: testdata/log checkpoint.%d", n)
	for _, in := range []Inclusion{
		{Name: fmt.Sprintf("%s, leaf %d, the leaf hash cut to 31 bytes", label, i), LeafHash: x(cut(leaf)), LeafIndex: i, TreeSize: n, Path: xs(path), Root: x(root)},
		{Name: fmt.Sprintf("%s, leaf %d, the root cut to 31 bytes", label, i), LeafHash: x(leaf), LeafIndex: i, TreeSize: n, Path: xs(path), Root: x(cut(root))},
		{Name: fmt.Sprintf("%s, leaf %d, path node 1 cut to 31 bytes", label, i), LeafHash: x(leaf), LeafIndex: i, TreeSize: n, Path: xs(with(path, 1, cut(path[1]))), Root: x(root)},
		{Name: "generated: tree_size 1, leaf 0, the leaf hash and the root both the empty string, the empty path (the bare RFC 9162 loop over byte strings reaches the root, as r = the leaf hash)", LeafHash: "", LeafIndex: 0, TreeSize: 1, Path: []string{}, Root: ""},
	} {
		in.UpstreamExpectation = "none"
		b.inclusion(in)
	}
	for _, cs := range []Consistency{
		{Name: fmt.Sprintf("%s, from size %d, root_1 cut to 31 bytes", label, m), TreeSize1: m, TreeSize2: n, Root1: x(cut(root6)), Root2: x(root), Path: xs(cpath)},
		{Name: fmt.Sprintf("%s, from size 4 (a power of two: root_1 is where the proof starts), root_1 cut to 31 bytes", label), TreeSize1: 4, TreeSize2: n, Root1: x(cut(root4)), Root2: x(root), Path: xs(cpath4)},
		{Name: fmt.Sprintf("%s, from size %d, path node 0 cut to 31 bytes", label, m), TreeSize1: m, TreeSize2: n, Root1: x(root6), Root2: x(root), Path: xs(with(cpath, 0, cut(cpath[0])))},
		{Name: fmt.Sprintf("%s, from size %d, root_2 cut to 31 bytes", label, m), TreeSize1: m, TreeSize2: n, Root1: x(root6), Root2: x(cut(root)), Path: xs(cpath)},
		{Name: fmt.Sprintf("%s to itself, the empty path, root_1 = root_2 = checkpoint.%d's root cut to 31 bytes", label, n), TreeSize1: n, TreeSize2: n, Root1: x(cut(root)), Root2: x(cut(root)), Path: []string{}},
		{Name: fmt.Sprintf("%s to itself, the empty path, root_1 = root_2 = the empty string", label), TreeSize1: n, TreeSize2: n, Root1: "", Root2: "", Path: []string{}},
	} {
		cs.UpstreamExpectation = "none"
		if c := b.consistency(cs); c.RFC9162Valid != nil {
			b.equalSizes++
		}
	}
	return nil
}

// fetching names the tiles a proof was built from.
func fetching(tiles []string) string {
	if len(tiles) == 0 {
		return ", fetching no tile"
	}
	return ", fetching " + strings.Join(tiles, " ")
}

func unused(kinds []string) map[string]bool {
	m := map[string]bool{}
	for _, k := range kinds {
		m[k] = false
	}
	return m
}

func seq(lo, hi uint64) []uint64 {
	var out []uint64
	for i := lo; i <= hi; i++ {
		out = append(out, i)
	}
	return out
}

// trackerProofs replays TestCheckLogStateTracker's "Consistent" case
// (client/client_test.go:117-134) over the published checkpoints: a
// LogStateTracker started at checkpoint.0 and updated to each next checkpoint
// through a shim that hands them out in turn (client_test.go:85-107). Each
// update builds a consistency proof with ProofBuilder and verifies it
// (client/client.go:384-421). It returns those proofs, by their two sizes.
func trackerProofs(pl *publishedLog) (map[[2]uint64][][]byte, error) {
	ctx := context.Background()
	raw := func(size uint64) []byte {
		r, _ := testdataFS.ReadFile(fmt.Sprintf("testdata/log/checkpoint.%d", size))
		return r
	}
	var queue [][]byte
	for _, s := range trackerConsistent {
		queue = append(queue, raw(s))
	}
	fetch := func(context.Context) ([]byte, error) { return queue[0], nil }
	v, err := note.NewVerifier(testLogPublicKey)
	if err != nil {
		return nil, err
	}
	lst, err := client.NewLogStateTracker(ctx, pl.server().fetch, queue[0], v, testOrigin, client.UnilateralConsensus(fetch))
	if err != nil {
		return nil, fmt.Errorf("NewLogStateTracker: %v", err)
	}
	out := map[[2]uint64][][]byte{}
	for i := range trackerConsistent {
		old, p, newRaw, err := lst.Update(ctx)
		if err != nil {
			return nil, fmt.Errorf("LogStateTracker.Update %d: %v", i, err)
		}
		if !bytes.Equal(newRaw, raw(trackerConsistent[i])) {
			return nil, fmt.Errorf("LogStateTracker.Update %d moved to a checkpoint other than checkpoint.%d", i, trackerConsistent[i])
		}
		if i > 0 && trackerConsistent[i-1] > 0 {
			if !bytes.Equal(old, raw(trackerConsistent[i-1])) {
				return nil, fmt.Errorf("LogStateTracker.Update %d moved from a checkpoint other than checkpoint.%d", i, trackerConsistent[i-1])
			}
			out[[2]uint64{trackerConsistent[i-1], trackerConsistent[i]}] = p
		} else if len(p) != 0 {
			return nil, fmt.Errorf("LogStateTracker.Update %d returned a proof from size 0", i)
		}
		queue = queue[1:]
		if len(queue) == 0 {
			break
		}
	}
	return out, nil
}

// cases adds, for tree t, the accepted inclusion proof of every index in
// indexes and the accepted consistency proof from every size in sizes1, each
// built by a fresh ProofBuilder over t's tiles, and their corruptions.
func (b *builder) cases(t *treeCtx, indexes, sizes1 []uint64) error {
	ctx := context.Background()
	for c, i := range indexes {
		pb, srv, err := proofBuilder(t.size, t.tiles)
		if err != nil {
			return err
		}
		path, err := pb.InclusionProof(ctx, i)
		if err != nil {
			return fmt.Errorf("%s: InclusionProof(%d): %v", t.label, i, err)
		}
		nodes, err := proof.Inclusion(i, t.size)
		if err != nil {
			return err
		}
		fetched, _ := srv.requested()
		if want := tilesOf(nodes.IDs, t.size); !slices.Equal(fetched, want) {
			return fmt.Errorf("%s leaf %d: ProofBuilder fetched %v, the nodes are in %v", t.label, i, fetched, want)
		}
		if ref := t.ref.Path(i, t.size); !equalPaths(path, ref) {
			return fmt.Errorf("%s leaf %d: ProofBuilder's path is not RFC 9162's PATH", t.label, i)
		}
		root, leaf := t.rootOf(t.size), t.leafHashes[i]
		st := subtrees(nodes.IDs)
		in := b.inclusion(Inclusion{
			Name:     fmt.Sprintf("%s: %s, leaf %d: ProofBuilder.InclusionProof%s", t.prefix, t.label, i, fetching(fetched)),
			LeafHash: x(leaf), LeafIndex: i, TreeSize: t.size, Path: xs(path), Root: x(root),
			UpstreamExpectation: "none", Subtrees: &st,
		})
		if !in.Valid {
			return fmt.Errorf("%s leaf %d: proof.VerifyInclusion refuses ProofBuilder's proof", t.label, i)
		}
		for _, m := range b.pickInclusion(t, c, i, leaf, path, root) {
			got := b.inclusion(Inclusion{
				Name:     fmt.Sprintf("generated: %s, leaf %d, %s", t.label, i, m.what),
				LeafHash: x(m.leafHash), LeafIndex: m.index, TreeSize: m.size, Path: xs(m.path), Root: x(m.root),
			})
			if got.Valid && !sizeKinds[m.kind] {
				return fmt.Errorf("%s: a %s corruption verifies", got.Name, m.kind)
			}
		}
	}
	for c, m := range sizes1 {
		pb, srv, err := proofBuilder(t.size, t.tiles)
		if err != nil {
			return err
		}
		path, err := pb.ConsistencyProof(ctx, m, t.size)
		if err != nil {
			return fmt.Errorf("%s: ConsistencyProof(%d, %d): %v", t.label, m, t.size, err)
		}
		nodes, err := proof.Consistency(m, t.size)
		if err != nil {
			return err
		}
		fetched, _ := srv.requested()
		if want := tilesOf(nodes.IDs, t.size); !slices.Equal(fetched, want) {
			return fmt.Errorf("%s from %d: ProofBuilder fetched %v, the nodes are in %v", t.label, m, fetched, want)
		}
		if ref := t.ref.Proof(m, t.size); !equalPaths(path, ref) {
			return fmt.Errorf("%s from %d: ProofBuilder's proof is not RFC 9162's PROOF", t.label, m)
		}
		root1, root2 := t.rootOf(m), t.rootOf(t.size)
		// A client holding only the larger checkpoint computes the smaller root
		// from the same tiles (client/client.go:253-274).
		if r, err := pb.SubtreeRoot(ctx, 0, m); err != nil || !bytes.Equal(r, root1) {
			return fmt.Errorf("%s: SubtreeRoot(0, %d) is %x (%v), the root of %d leaves %x", t.label, m, r, err, m, root1)
		}
		how := "ProofBuilder.ConsistencyProof"
		expect := "none"
		if p, ok := b.tracker[[2]uint64{m, t.size}]; ok && t.prefix == "published" {
			if !equalPaths(p, path) {
				return fmt.Errorf("%s from %d: LogStateTracker's proof differs from ProofBuilder's", t.label, m)
			}
			how = "client/client_test.go:117-134 TestCheckLogStateTracker \"Consistent\": LogStateTracker.Update's ProofBuilder.ConsistencyProof, verified (client/client.go:401-412)"
			expect = "valid"
		}
		st := subtrees(nodes.IDs)
		cs := b.consistency(Consistency{
			Name:      fmt.Sprintf("%s: %s, from size %d: %s%s", t.prefix, t.label, m, how, fetching(fetched)),
			TreeSize1: m, TreeSize2: t.size, Root1: x(root1), Root2: x(root2), Path: xs(path),
			UpstreamExpectation: expect, Subtrees: &st,
		})
		if !cs.Valid {
			return fmt.Errorf("%s from %d: proof.VerifyConsistency refuses ProofBuilder's proof", t.label, m)
		}
		for _, mu := range b.pickConsistency(t, c, m, path, root1, root2) {
			got := b.consistency(Consistency{
				Name:      fmt.Sprintf("generated: %s, from size %d, %s", t.label, m, mu.what),
				TreeSize1: mu.size1, TreeSize2: mu.size2, Root1: x(mu.root1), Root2: x(mu.root2), Path: xs(mu.path),
			})
			if got.Valid && !sizeKinds[mu.kind] {
				return fmt.Errorf("%s: a %s corruption verifies", got.Name, mu.kind)
			}
		}
	}
	return nil
}

// stillVerifies ends the name of a corruption that verifies all the same: only
// a changed tree size does, where the path folds the same way at both sizes.
// Nothing in a proof binds the size but the root it reaches.
const stillVerifies = " (still verifies: the path folds the same way at this size, and only the root binds a size)"

// inclusion sets a case's verdicts and adds it. The RFC 9162 verdict is the
// reference's in interop/go/ours, written with crypto/sha256 alone, over SHA-256
// values: a hash that is not 32 bytes fails. Where it differs from Valid, the case
// records it as rfc9162_valid.
func (b *builder) inclusion(in Inclusion) Inclusion {
	leaf, path, root := unx(in.LeafHash), unxs(in.Path), unx(in.Root)
	in.Valid = proof.VerifyInclusion(hasher, in.LeafIndex, in.TreeSize, leaf, path, root) == nil
	if rfc := ours.RFC9162.VerifyInclusionHashes(leaf, in.LeafIndex, in.TreeSize, path, root); rfc != in.Valid {
		in.RFC9162Valid = &rfc
	}
	if in.UpstreamExpectation == "" {
		in.UpstreamExpectation = "none"
		if in.Valid {
			in.Name += stillVerifies
			b.still++
		}
	}
	b.f.Inclusion = append(b.f.Inclusion, in)
	return in
}

func (b *builder) consistency(cs Consistency) Consistency {
	root1, root2, path := unx(cs.Root1), unx(cs.Root2), unxs(cs.Path)
	cs.Valid = proof.VerifyConsistency(hasher, cs.TreeSize1, cs.TreeSize2, path, root1, root2) == nil
	if rfc := ours.RFC9162.VerifyConsistencyHashes(cs.TreeSize1, cs.TreeSize2, path, root1, root2); rfc != cs.Valid {
		cs.RFC9162Valid = &rfc
	}
	if cs.UpstreamExpectation == "" {
		cs.UpstreamExpectation = "none"
		if cs.Valid {
			cs.Name += stillVerifies
			b.still++
		}
	}
	b.f.Consistency = append(b.f.Consistency, cs)
	return cs
}

type inclMut struct {
	kind, what  string
	leafHash    []byte
	index, size uint64
	path        [][]byte
	root        []byte
}

type consMut struct {
	kind, what   string
	size1, size2 uint64
	path         [][]byte
	root1, root2 []byte
}

func flip(h []byte) []byte {
	out := bytes.Clone(h)
	out[0] ^= 0x01
	return out
}

func swapAt(p [][]byte, k int) [][]byte {
	out := slices.Clone(p)
	out[k], out[k+1] = out[k+1], out[k]
	return out
}

func with(p [][]byte, k int, h []byte) [][]byte {
	out := slices.Clone(p)
	out[k] = h
	return out
}

// The corruption kinds, in the order they rotate through.
var inclusionKinds = []string{"node changed", "last node dropped", "node added", "nodes swapped", "index changed", "size up", "size down", "other leaf", "older root", "index = size", "first node dropped"}

var consistencyKinds = []string{"node changed", "last node dropped", "node added", "nodes swapped", "size1 up", "size1 down", "size2 up", "size2 down", "from size 0", "sizes swapped", "equal sizes", "root_1 changed", "root_2 changed", "first node dropped"}

// pickInclusion is one or two corruptions of an accepted inclusion proof, the
// c-th of its tree, rotating through the kinds that apply.
func (b *builder) pickInclusion(t *treeCtx, c int, i uint64, leaf []byte, path [][]byte, root []byte) []inclMut {
	n, lp := t.size, len(path)
	var all []inclMut
	add := func(kind string, m inclMut) {
		if m.leafHash == nil {
			m.leafHash = leaf
		}
		if m.path == nil {
			m.path = path
		}
		if m.root == nil {
			m.root = root
		}
		m.kind = kind
		all = append(all, m)
	}
	if lp > 0 {
		k := c % lp
		add("node changed", inclMut{what: fmt.Sprintf("path node %d changed (its first byte xor 0x01)", k), index: i, size: n, path: with(path, k, flip(path[k]))})
		add("last node dropped", inclMut{what: fmt.Sprintf("the path cut to its first %d of %d nodes", lp-1, lp), index: i, size: n, path: path[:lp-1]})
	}
	add("node added", inclMut{what: "the leaf hash appended to the path", index: i, size: n, path: append(slices.Clone(path), leaf)})
	if lp > 1 {
		k := c % (lp - 1)
		add("nodes swapped", inclMut{what: fmt.Sprintf("path nodes %d and %d swapped", k, k+1), index: i, size: n, path: swapAt(path, k)})
	}
	if n > 1 {
		j := i ^ 1
		if j >= n {
			j = i - 1
		}
		add("index changed", inclMut{what: fmt.Sprintf("leaf_index %d", j), index: j, size: n})
	}
	add("size up", inclMut{what: fmt.Sprintf("tree_size %d", n+1), index: i, size: n + 1})
	if n-1 > i {
		add("size down", inclMut{what: fmt.Sprintf("tree_size %d", n-1), index: i, size: n - 1})
	}
	if n > 1 {
		j := (i + 1) % n
		add("other leaf", inclMut{what: fmt.Sprintf("the leaf hash of leaf %d", j), leafHash: t.leafHashes[j], index: i, size: n})
		add("older root", inclMut{what: fmt.Sprintf("the root of tree_size %d", n-1), index: i, size: n, root: t.rootOf(n - 1)})
	}
	add("index = size", inclMut{what: fmt.Sprintf("leaf_index %d = tree_size", n), index: n, size: n})
	if lp > 1 {
		add("first node dropped", inclMut{what: "the first path node dropped", index: i, size: n, path: path[1:]})
	}
	return pick(all, c, t.small, func(m inclMut) string { return m.kind }, b.kindsInc)
}

func (b *builder) pickConsistency(t *treeCtx, c int, m uint64, path [][]byte, root1, root2 []byte) []consMut {
	n, lp := t.size, len(path)
	var all []consMut
	add := func(kind string, mu consMut) {
		if mu.path == nil {
			mu.path = path
		}
		mu.kind = kind
		all = append(all, mu)
	}
	same := consMut{size1: m, size2: n, root1: root1, root2: root2}
	set := func(what string, f func(*consMut)) consMut {
		mu := same
		mu.what = what
		f(&mu)
		return mu
	}
	if lp > 0 {
		k := c % lp
		add("node changed", set(fmt.Sprintf("path node %d changed (its first byte xor 0x01)", k), func(mu *consMut) { mu.path = with(path, k, flip(path[k])) }))
		add("last node dropped", set(fmt.Sprintf("the path cut to its first %d of %d nodes", lp-1, lp), func(mu *consMut) { mu.path = path[:lp-1] }))
	}
	add("node added", set("root_1 appended to the path", func(mu *consMut) { mu.path = append(slices.Clone(path), root1) }))
	if lp > 1 {
		k := c % (lp - 1)
		add("nodes swapped", set(fmt.Sprintf("path nodes %d and %d swapped", k, k+1), func(mu *consMut) { mu.path = swapAt(path, k) }))
	}
	if m < n {
		add("size1 up", set(fmt.Sprintf("tree_size_1 %d", m+1), func(mu *consMut) { mu.size1 = m + 1 }))
	}
	if m > 1 {
		add("size1 down", set(fmt.Sprintf("tree_size_1 %d", m-1), func(mu *consMut) { mu.size1 = m - 1 }))
	}
	add("size2 up", set(fmt.Sprintf("tree_size_2 %d", n+1), func(mu *consMut) { mu.size2 = n + 1 }))
	if n-1 >= m && n > 1 {
		add("size2 down", set(fmt.Sprintf("tree_size_2 %d", n-1), func(mu *consMut) { mu.size2 = n - 1 }))
	}
	add("from size 0", set("tree_size_1 0 and root_1 the empty root (a proof from size 0)", func(mu *consMut) { mu.size1, mu.root1 = 0, hasher.EmptyRoot() }))
	if m < n {
		add("sizes swapped", set(fmt.Sprintf("the sizes and roots swapped (tree_size_1 %d > tree_size_2 %d)", n, m), func(mu *consMut) {
			mu.size1, mu.size2, mu.root1, mu.root2 = n, m, root2, root1
		}))
	}
	if lp > 0 {
		add("equal sizes", set(fmt.Sprintf("tree_size_1 %d = tree_size_2 and root_1 = root_2, with this non-empty path", n), func(mu *consMut) { mu.size1, mu.root1 = n, root2 }))
	} else {
		add("equal sizes", set("equal sizes with root_1 as the path, which must be empty", func(mu *consMut) { mu.path = [][]byte{root1} }))
	}
	add("root_1 changed", set("root_1 changed (its first byte xor 0x01)", func(mu *consMut) { mu.root1 = flip(root1) }))
	add("root_2 changed", set("root_2 changed (its first byte xor 0x01)", func(mu *consMut) { mu.root2 = flip(root2) }))
	if lp > 1 {
		add("first node dropped", set("the first path node dropped", func(mu *consMut) { mu.path = path[1:] }))
	}
	return pick(all, c, t.small, func(mu consMut) string { return mu.kind }, b.kindsCon)
}

// pick takes the c-th of the applicable corruptions, and for a small tree also
// the one halfway round, marking their kinds used.
func pick[M any](all []M, c int, small bool, kindOf func(M) string, used map[string]bool) []M {
	idx := []int{c % len(all)}
	if small {
		if j := (c + len(all)/2) % len(all); j != idx[0] {
			idx = append(idx, j)
		}
	}
	var out []M
	for _, i := range idx {
		kind := kindOf(all[i])
		if _, known := used[kind]; !known {
			panic("unknown corruption kind " + kind)
		}
		used[kind] = true
		out = append(out, all[i])
	}
	return out
}

// sizeKinds are the corruptions that may still verify: a proof binds a tree
// size only through the root it reaches.
var sizeKinds = map[string]bool{"size up": true, "size down": true, "size1 up": true, "size1 down": true, "size2 up": true, "size2 down": true}

func subtrees(ids []compact.NodeID) []Subtree {
	out := make([]Subtree, len(ids))
	for i, id := range ids {
		out[i] = Subtree{uint64(id.Level), id.Index}
	}
	return out
}

func equalPaths(a, b [][]byte) bool {
	return slices.EqualFunc(a, b, bytes.Equal)
}

func x(b []byte) string { return hex.EncodeToString(b) }

func xs(bs [][]byte) []string {
	out := make([]string, len(bs))
	for i, b := range bs {
		out[i] = x(b)
	}
	return out
}

// unx decodes a hex string the build itself wrote.
func unx(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func unxs(ss []string) [][]byte {
	out := make([][]byte, len(ss))
	for i, s := range ss {
		out[i] = unx(s)
	}
	return out
}

var errNotHex = errors.New("not lowercase hex")

// hexOf decodes a hash from the file, which must be lowercase hex.
func hexOf(s string) ([]byte, error) {
	b, err := hex.DecodeString(s)
	if err != nil || s != strings.ToLower(s) {
		return nil, fmt.Errorf("%q: %w", s, errNotHex)
	}
	return b, nil
}
