// Copyright (c) 2025-2026 Truestamp, Inc.
// SPDX-License-Identifier: Apache-2.0
//
// Contains test logic transcribed from
// github.com/google/certificate-transparency@v0.0.0-20230802103341-0fe5116f4289
// (Apache-2.0): python/ct/crypto/merkle_test.py:398-497 (the rightmost-node
// proofs and proofs_per_tree_size); and the JSON shapes inclusionProbe and
// consistencyProbe from
// github.com/transparency-dev/merkle@v0.0.3-0.20261202192759-29b90f24a06d
// (Apache-2.0, Copyright Google LLC) proof/verify_test.go:29-39 and 55-65; at
// the line ranges named below. The upstream licenses are vendored as
// LICENSE-certificate-transparency and LICENSE-transparency-dev-merkle; see
// NOTICE.

package main

// build assembles the fixture file from the verbatim upstream literals in
// upstream_tdm.go, upstream_main.go and upstream_lineage.go, and from the
// upstream testdata embedded from testdata/upstream. Values that upstream
// derives (leaf hashes of upstream leaf data, the few node hashes the Python
// CT tests build by formula, and the paths of the proof_test.go node-ID
// shapes) are computed here with indepHasher, a direct crypto/sha256
// implementation of the RFC 9162 prefixes, so that no fixture value comes
// from the implementation under test except:
//   - the "valid" flag of every case, which the format defines as the
//     implementation's verifier verdict, and
//   - the "generated:" cases, which are the implementation's own output by
//     design (and are checked against the verbatim reference functions).
// check.go then confirms every value with the implementation's functions.

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/transparency-dev/merkle/compact"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/merkle/testonly"
	"github.com/truestamp/truestamp-merkle-ex/interop/go/ours"
)

type HashCheck struct {
	Name     string  `json:"name"`
	Kind     string  `json:"kind"`
	InputHex *string `json:"input_hex,omitempty"`
	Left     *string `json:"left,omitempty"`
	Right    *string `json:"right,omitempty"`
	Hash     string  `json:"hash"`
}

// Tree lists either leaf_hashes (with leaf_data when upstream gives the
// data), or, for the compact/range_test.go golden trees, a leaf_data_rule with
// leaf_data and leaf_hashes null.
type Tree struct {
	Name         string        `json:"name"`
	LeafData     []string      `json:"leaf_data"`
	LeafHashes   []string      `json:"leaf_hashes"`
	LeafDataRule *LeafDataRule `json:"leaf_data_rule"`
	TreeSize     uint64        `json:"tree_size"`
	Root         string        `json:"root"`
}

type Inclusion struct {
	Name      string   `json:"name"`
	LeafHash  string   `json:"leaf_hash"`
	LeafIndex uint64   `json:"leaf_index"`
	TreeSize  uint64   `json:"tree_size"`
	Path      []string `json:"path"`
	Root      string   `json:"root"`
	Valid     bool     `json:"valid"`
	// RFC9162Valid is present only when the implementation's verdict differs
	// from RFC 9162 section 2.1.3.2 (VerifyInclusionHashes, rfc9162.go); it is the RFC
	// answer. No inclusion case in this file needs it.
	RFC9162Valid        *bool  `json:"rfc9162_valid,omitempty"`
	UpstreamExpectation string `json:"upstream_expectation"`
	// Subtrees, where present, is proof.Inclusion's node IDs, [level, index].
	Subtrees *[]Subtree `json:"subtrees,omitempty"`
}

// Consistency is one consistency case. RFC9162Valid is present only when the
// implementation's verdict differs from VerifyConsistencyHashes (rfc9162.go).
type Consistency struct {
	Name                string     `json:"name"`
	TreeSize1           uint64     `json:"tree_size_1"`
	TreeSize2           uint64     `json:"tree_size_2"`
	Root1               string     `json:"root_1"`
	Root2               string     `json:"root_2"`
	Path                []string   `json:"path"`
	Valid               bool       `json:"valid"`
	RFC9162Valid        *bool      `json:"rfc9162_valid,omitempty"`
	UpstreamExpectation string     `json:"upstream_expectation"`
	Subtrees            *[]Subtree `json:"subtrees,omitempty"`
}

// Subtree is a perfect subtree, [level, index]: compact.NodeID{Level, Index}.
type Subtree = ours.Subtree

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

// subtreeList is the fixture form of node IDs: never null.
func subtreeList(ids []compact.NodeID) *[]Subtree {
	out := make([]Subtree, len(ids))
	for i, id := range ids {
		out[i] = Subtree{uint64(id.Level), id.Index}
	}
	return &out
}

// ---------------------------------------------------------------------------
// The upstream testdata, embedded (see testdata/upstream/SOURCE.txt).
// ---------------------------------------------------------------------------

//go:embed testdata/upstream
var upstreamTestdata embed.FS

const upstreamTestdataDir = "testdata/upstream"

// upstreamInclusionProbe is the JSON shape of the pin's testdata/inclusion,
// proof/verify_test.go:29-39 (type inclusionProbe).
type upstreamInclusionProbe struct {
	LeafIdx  uint64   `json:"leafIdx"`
	TreeSize uint64   `json:"treeSize"`
	Root     []byte   `json:"root"`
	LeafHash []byte   `json:"leafHash"`
	Proof    [][]byte `json:"proof"`

	Desc      string `json:"desc"`
	WantError bool   `json:"wantErr"`
}

// upstreamConsistencyProbe is the JSON shape of the pin's
// testdata/consistency, proof/verify_test.go:55-65 (type consistencyProbe).
type upstreamConsistencyProbe struct {
	Size1 uint64   `json:"size1"`
	Size2 uint64   `json:"size2"`
	Root1 []byte   `json:"root1"`
	Root2 []byte   `json:"root2"`
	Proof [][]byte `json:"proof"`

	Desc      string `json:"desc"`
	WantError bool   `json:"wantErr"`
}

// upstreamFiles lists the .json files under testdata/upstream/<dir>, as
// paths relative to testdata/upstream, in lexical order.
func upstreamFiles(dir string) ([]string, error) {
	var files []string
	root := upstreamTestdataDir + "/" + dir
	err := fs.WalkDir(upstreamTestdata, root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && path.Ext(p) == ".json" {
			files = append(files, strings.TrimPrefix(p, upstreamTestdataDir+"/"))
		}
		return nil
	})
	sort.Strings(files)
	return files, err
}

// readUpstream parses one embedded file, rejecting members the shape lacks.
func readUpstream(rel string, v any) error {
	data, err := upstreamTestdata.ReadFile(upstreamTestdataDir + "/" + rel)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// testdataConsistencyName names the fixture case of one testdata/consistency
// file: its path in the upstream module, and its desc.
func testdataConsistencyName(rel, desc string) string {
	return fmt.Sprintf("%s/%s %q", pTestdata, strings.TrimPrefix(rel, "consistency/"), desc)
}

// indepHasher is RFC 9162 section 2.1 hashing written directly on
// crypto/sha256. It satisfies merkle.LogHasher so the verbatim upstream
// reference functions (refRootHash) can run on it.
type indepHasher struct{}

func (indepHasher) EmptyRoot() []byte {
	h := sha256.Sum256(nil)
	return h[:]
}

func (indepHasher) HashLeaf(b []byte) []byte {
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(b)
	return h.Sum(nil)
}

func (indepHasher) HashChildren(l, r []byte) []byte {
	h := sha256.New()
	h.Write([]byte{0x01})
	h.Write(l)
	h.Write(r)
	return h.Sum(nil)
}

func (indepHasher) Size() int { return sha256.Size }

var ih = indepHasher{}

func x(b []byte) string { return hex.EncodeToString(b) }

func xs(bs [][]byte) []string {
	out := make([]string, 0, len(bs))
	for _, b := range bs {
		out = append(out, x(b))
	}
	return out
}

func sp(s string) *string { return &s }

func nonNil(p [][]byte) [][]byte {
	if p == nil {
		return [][]byte{}
	}
	return p
}

func b64(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

const (
	pVerify    = "published: proof/verify_test.go@v0.0.2"
	pProof     = "published: proof/proof_test.go"
	pRef       = "published: testonly/reference_test.go"
	pConst     = "published: testonly/constants.go"
	pRFC       = "published: rfc6962/rfc6962_test.go"
	pGolden    = "published: compact/range_test.go TestGetRootHashGolden"
	pTrillian  = "trillian: merkle/log_verifier_test.go@v1.0.1"
	pCtCpp     = "ct-cpp: cpp/merkletree"
	pCtPy      = "ct-python: python/ct/crypto/merkle_test.py"
	pGenerated = "generated: testonly/tree_test.go genEntries (strconv.Itoa)"
	pVectors   = "published: testonly/vectors_test.go"
	pTestdata  = "published: testdata/consistency"
)

// tdm is the module path and version under test, the prefix of its sources.
const tdm = implModule + "@" + implVersion

var sources = []string{
	tdm + " (main branch, commit 29b90f24a06d, untagged; the version tesserad and Tessera use) testonly/constants.go:21-33 LeafInputs (8 leaf inputs)",
	tdm + " testonly/constants.go:39-60 NodeHashes (every complete subtree hash of the 8-leaf tree)",
	tdm + " testonly/constants.go:65-77 RootHashes (roots for tree sizes 0..8)",
	tdm + " testonly/constants.go:99-101 EmptyRootHash",
	tdm + " rfc6962/rfc6962_test.go:23-70 TestRFC6962Hasher (empty root, empty leaf, leaf, node vectors)",
	"github.com/transparency-dev/merkle@v0.0.2 proof/verify_test.go:40-111 sha256SomeHash, sha256EmptyTreeHash, inclusionProofs, consistencyProofs, roots, leaves (the pin's proof/verify_test.go has no literal tables: it reads the same cases from testdata/)",
	"github.com/transparency-dev/merkle@v0.0.2 proof/verify_test.go:136-176 corruptInclusionProof (corruption generator, copied verbatim and run over inclusionProofs[1..5])",
	"github.com/transparency-dev/merkle@v0.0.2 proof/verify_test.go:272-297 TestVerifyInclusionSingleEntry (4 cases)",
	"github.com/transparency-dev/merkle@v0.0.2 proof/verify_test.go:299-329 TestVerifyInclusion (12 invalid probes, then verifierCheck over inclusionProofs[1..5])",
	tdm + " testdata/inclusion/**/*.json (98 files, read by proof/verify_test.go:81-131 TestVerifyInclusionProbes; upstream's materialization of the v0.0.2 inclusion cases above, matched one for one, adds no case)",
	tdm + " testdata/consistency/**/*.json (98 files, read by proof/verify_test.go:185-235 TestVerifyConsistencyProbes; the consistency cases named 'published: testdata/consistency/...', expectation from wantErr)",
	"github.com/transparency-dev/merkle@v0.0.2 proof/verify_test.go:178-220,248-270,331-382 corruptConsistencyProof, verifierConsistencyCheck and TestVerifyConsistency (the generator of the testdata/consistency files, rerun by the interop program against them)",
	tdm + " testonly/reference_test.go:36-66,71-103,174-179 refRootHash, refInclusionProof, refConsistencyProof, downToPowerOfTwo (the reference every derived path here is checked against)",
	tdm + " testonly/reference_test.go:191-231 TestRefInclusionProof (7 published paths; 2 not already in verify_test.go)",
	tdm + " testonly/reference_test.go:233-263 TestRefConsistencyProof (4 published paths, all among the testdata/consistency happy paths; rerun, adds no case)",
	tdm + " compact/range_test.go:413-497 TestGetRootHashGolden (roots for 11 sizes up to 65535, plus ephemeral node hashes; leaf data at line 474, given here as leaf_data_rule u16le)",
	tdm + " proof/proof_test.go:47-131 TestInclusion (25 node-ID shapes: 5 index >= size errors, 20 paths of which 2 repeat; materialized as hash-level proofs over genEntries leaf data, the IDs given as subtrees)",
	tdm + " proof/proof_test.go:327-413 TestConsistency (29 node-ID shapes: 4 errors, 25 proofs; materialized the same way)",
	tdm + " testonly/tree_test.go:268-275 genEntries (leaf data of the proof_test.go cases and of the generated: cases)",
	"github.com/google/trillian@v1.0.1 merkle/log_verifier_test.go:165-173 verifierCheck 'Modify single element of the proof' (proof[i] = sha256EmptyTreeHash; unchanged through v1.1.0)",
	"github.com/google/trillian@v1.0.1 merkle/log_verifier_test.go:299-314 TestVerifyInclusionProof 'invalid path 1-4' probes (root []byte{}, leafHash []byte{1})",
	"github.com/google/trillian@v1.0.1 merkle/log_verifier_test.go:208-297,346-415 verifierConsistencyCheck and TestVerifyConsistencyProof (the older consistency corruptions and probes, unchanged through v1.1.0)",
	"github.com/google/trillian@v1.4.2 merkle/ (last release shipping the merkle packages; inclusion and consistency fixtures identical to transparency-dev/merkle@v0.0.2 without its {6, 7} proof, nothing additional; its logverifier is used as a second verifier)",
	"github.com/google/certificate-transparency@v0.0.0-20230802103341-0fe5116f4289 cpp/merkletree/tree_hasher_test.cc:31-45 sha256_leaves, sha256_nodes",
	"github.com/google/certificate-transparency@v0.0.0-20230802103341-0fe5116f4289 cpp/merkletree/merkle_tree_test.cc:662-726 VerifierCheck (wrong leaf as hashed data at 677-680; element replacement at 689-695)",
	"github.com/google/certificate-transparency@v0.0.0-20230802103341-0fe5116f4289 cpp/merkletree/merkle_tree_test.cc:809-824 MerkleVerifierTest.VerifyPath invalid-path probes",
	"github.com/google/certificate-transparency@v0.0.0-20230802103341-0fe5116f4289 cpp/merkletree/merkle_tree_test.cc:596-617,728-806,850-886 kSHA256Proofs, VerifierConsistencyCheck and MerkleVerifierTest.VerifyConsistencyProof",
	"github.com/google/certificate-transparency@v0.0.0-20230802103341-0fe5116f4289 python/ct/crypto/merkle_test.py:80-86 TreeHasherTest.test_hash_full_tree (5-leaf tree \"abcde\", root by the formula h(h(h(l,l),h(l,l)),l))",
	"github.com/google/certificate-transparency@v0.0.0-20230802103341-0fe5116f4289 python/ct/crypto/merkle_test.py:176-247 real CT log inclusion proof (leaf 848049 of 3630887, 22-hash audit path, raw leaf, leaf hash, root)",
	"github.com/google/certificate-transparency@v0.0.0-20230802103341-0fe5116f4289 python/ct/crypto/merkle_test.py:253-254,344-497 MerkleVerifierTest inclusion tests (good/bad/short/long proofs, rightmost-node proofs, all proofs for tree sizes 1..4)",
	"github.com/google/certificate-transparency@v0.0.0-20230802103341-0fe5116f4289 python/ct/crypto/merkle_test.py:151-173,256-342 MerkleVerifierTest sha256_proofs and consistency tests",
	tdm + " testonly/vectors_test.go:26-104 TestSubtreeHashVectors (digest " + subtreeHashVectorsWant + ") and TestSubtreeInclusionProofVectors (digest " + subtreeInclusionProofVectorsWant + "), the draft-ietf-plants-merkle-tree-certs 'Subtree Test Vectors' over 130 one-byte leaves d[i] = i; the interop program reproduces both digests over the full row sets; a deterministic subset of the start = 0 inclusion rows is listed here (see notes)",
	tdm + " testonly/tree.go:162-198 isSubtreeValid and bitCeil (the row filter of those two tests)",
}

type builder struct {
	f        *Fixture
	consSeen map[string]bool
}

func (b *builder) leafCheck(name string, input []byte, hash []byte) {
	b.f.HashChecks = append(b.f.HashChecks, HashCheck{Name: name, Kind: "leaf", InputHex: sp(x(input)), Hash: x(hash)})
}

func (b *builder) nodeCheck(name string, left, right, hash []byte) {
	b.f.HashChecks = append(b.f.HashChecks, HashCheck{Name: name, Kind: "node", Left: sp(x(left)), Right: sp(x(right)), Hash: x(hash)})
}

func (b *builder) tree(name string, leafData [][]byte, leafHashes [][]byte, root []byte) {
	if len(leafData) != len(leafHashes) {
		panic(name)
	}
	b.f.Trees = append(b.f.Trees, Tree{
		Name:       name,
		LeafData:   xs(leafData),
		LeafHashes: xs(leafHashes),
		TreeSize:   uint64(len(leafHashes)),
		Root:       x(root),
	})
}

// treeRule records a tree whose leaves follow a leaf_data_rule; leaf_data and
// leaf_hashes are null.
func (b *builder) treeRule(name string, rule LeafDataRule, size uint64, root []byte) {
	b.f.Trees = append(b.f.Trees, Tree{
		Name:         name,
		LeafDataRule: &rule,
		TreeSize:     size,
		Root:         x(root),
	})
}

// incl records an inclusion case. valid is always the implementation's
// verdict, per the format; rfc9162_valid is set only where that verdict
// differs from RFC 9162 section 2.1.3.2.
func (b *builder) incl(name string, leafHash []byte, index, size uint64, path [][]byte, root []byte, expectation string) {
	b.inclIDs(name, leafHash, index, size, path, root, expectation, nil)
}

// inclIDs is incl with the subtrees the proof is built from (nil: none).
func (b *builder) inclIDs(name string, leafHash []byte, index, size uint64, path [][]byte, root []byte, expectation string, ids []compact.NodeID) {
	err := proof.VerifyInclusion(rfc6962.DefaultHasher, index, size, leafHash, path, root)
	var rfcValid *bool
	if rfc := ours.RFC9162.VerifyInclusionHashes(leafHash, index, size, path, root); rfc != (err == nil) {
		rfcValid = &rfc
	}
	b.f.Inclusion = append(b.f.Inclusion, Inclusion{
		Name:                name,
		LeafHash:            x(leafHash),
		LeafIndex:           index,
		TreeSize:            size,
		Path:                xs(path),
		Root:                x(root),
		Valid:               err == nil,
		RFC9162Valid:        rfcValid,
		UpstreamExpectation: expectation,
		Subtrees:            optSubtrees(ids),
	})
}

// optSubtrees is subtreeList, or nil (no member) for nil IDs.
func optSubtrees(ids []compact.NodeID) *[]Subtree {
	if ids == nil {
		return nil
	}
	return subtreeList(ids)
}

// cons records a consistency case, the same way as incl: valid is the
// implementation's verdict, rfc9162_valid is set only where it differs from
// VerifyConsistencyHashes.
func (b *builder) cons(name string, size1, size2 uint64, root1, root2 []byte, path [][]byte, expectation string, ids []compact.NodeID) {
	err := proof.VerifyConsistency(rfc6962.DefaultHasher, size1, size2, path, root1, root2)
	var rfcValid *bool
	if rfc := ours.RFC9162.VerifyConsistencyHashes(size1, size2, path, root1, root2); rfc != (err == nil) {
		rfcValid = &rfc
	}
	b.f.Consistency = append(b.f.Consistency, Consistency{
		Name:                name,
		TreeSize1:           size1,
		TreeSize2:           size2,
		Root1:               x(root1),
		Root2:               x(root2),
		Path:                xs(path),
		Valid:               err == nil,
		RFC9162Valid:        rfcValid,
		UpstreamExpectation: expectation,
		Subtrees:            optSubtrees(ids),
	})
	b.consSeen[consKey(size1, size2, root1, root2, path, expectation)] = true
}

// consOnce records a lineage case unless the file already has a case with
// the same input and the same upstream expectation.
func (b *builder) consOnce(name string, p lineageConsistencyProbe) {
	exp := "invalid"
	if p.accepts {
		exp = "valid"
	}
	if b.consSeen[consKey(p.size1, p.size2, p.root1, p.root2, p.proof, exp)] {
		return
	}
	b.cons(name, p.size1, p.size2, p.root1, p.root2, p.proof, exp, nil)
}

func consKey(size1, size2 uint64, root1, root2 []byte, path [][]byte, expectation string) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%d|%d|%x|%x|%s", size1, size2, root1, root2, expectation)
	for _, p := range path {
		fmt.Fprintf(&sb, "|%x", p)
	}
	return sb.String()
}

// proofTestInclusionName names the materialization of one proof_test.go
// TestInclusion row after its upstream subtest ("size:index").
func proofTestInclusionName(tc proofInclusionCase) string {
	if tc.wantErr {
		return fmt.Sprintf("%s TestInclusion/%d:%d (index %d >= size %d, rejected by proof.Inclusion): leaf hash of genEntries[%d], root of genEntries[:%d], empty path",
			pProof, tc.size, tc.index, tc.index, tc.size, tc.index, tc.size)
	}
	ids, eph := shapeIDs(tc.want)
	return fmt.Sprintf("%s TestInclusion/%d:%d (index %d, size %d): upstream node IDs [%s], ephemeral rehash %s, hashed over genEntries (derived)",
		pProof, tc.size, tc.index, tc.index, tc.size, ids, eph)
}

// proofTestInclusionTreeName names the genEntries trees added for the
// TestInclusion sizes that no generated: tree covers.
func proofTestInclusionTreeName(n uint64) string {
	return fmt.Sprintf("%s TestInclusion tree of size %d over genEntries (testonly/tree_test.go:268-275; root derived by refRootHash)", pProof, n)
}

// shapeIDs writes node IDs as "(level,index) ..." and the ephemeral fold.
func shapeIDs(s nodesShape) (string, string) {
	ids := make([]string, len(s.IDs))
	for i, id := range s.IDs {
		ids[i] = fmt.Sprintf("(%d,%d)", id.Level, id.Index)
	}
	eph := "none"
	if s.begin < s.end {
		eph = fmt.Sprintf("IDs[%d:%d]", s.begin, s.end)
	}
	return strings.Join(ids, " "), eph
}

// proofTestConsistencyName names the materialization of one proof_test.go
// TestConsistency row after its upstream subtest ("size1:size2").
func proofTestConsistencyName(tc proofConsistencyCase) string {
	if tc.wantErr {
		return fmt.Sprintf("%s TestConsistency/%d:%d (rejected by proof.Consistency): roots of genEntries[:%d] and genEntries[:%d], empty path",
			pProof, tc.size1, tc.size2, tc.size1, tc.size2)
	}
	ids, eph := shapeIDs(tc.want)
	return fmt.Sprintf("%s TestConsistency/%d:%d: upstream node IDs [%s], ephemeral rehash %s, hashed over genEntries (derived)",
		pProof, tc.size1, tc.size2, ids, eph)
}

// generatedMaxSize is the largest generated: tree whose leaves are listed
// (sizes 1..16 over genEntries, with every inclusion proof); the larger
// generated: trees of generatedConsistencySizes give leaf_data_rule
// decimal_ascii instead.
const generatedMaxSize = 16

// generatedConsistencySizes are the tree sizes n of the generated:
// consistency proofs, from every m that generatedConsistencyFrom keeps.
var generatedConsistencySizes = []uint64{
	1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
	31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257, 1000,
}

// generatedEntries is the largest generated: tree.
const generatedEntries = 1000

// spreadAbove is the largest n whose generated: consistency proofs include
// every 0 < m <= n; above it they take a spread of m, to keep the file near
// 3 MB.
const spreadAbove = 65

// generatedConsistencyFrom reports whether the generated: cases include the
// proof from m to n: every m for n <= spreadAbove; for larger n, m <= 9, the
// last ten (n - 9 <= m), each power of two 2^k and 2^k +- 1, n/2 and n/2 +- 1
// (integer division), and every multiple of 5.
func generatedConsistencyFrom(m, n uint64) bool {
	if n <= spreadAbove || m <= 9 || m+9 >= n || m%5 == 0 {
		return true
	}
	if half := n / 2; m+1 >= half && m <= half+1 {
		return true
	}
	for _, near := range []uint64{m - 1, m, m + 1} {
		if near&(near-1) == 0 {
			return true
		}
	}
	return false
}

// shapePath turns one TestInclusion or TestConsistency row's node IDs into a
// proof over entries, independently of the implementation: each ID (level,
// index) is the perfect subtree over leaves [index << level, (index + 1) <<
// level), hashed with the verbatim reference refRootHash on indepHasher, and
// IDs[begin:end] fold into the ephemeral node from lower to upper levels,
// acc = node(IDs[i], acc), as documented for proof.Nodes.Rehash.
func shapePath(s nodesShape, entries [][]byte, size uint64) [][]byte {
	hashes := make([][]byte, len(s.IDs))
	for i, id := range s.IDs {
		begin, end := id.Index<<id.Level, (id.Index+1)<<id.Level
		if end > size {
			panic(fmt.Sprintf("node (%d,%d) covers [%d,%d) beyond size %d", id.Level, id.Index, begin, end, size))
		}
		hashes[i] = refRootHash(entries[begin:end], ih)
	}
	out := [][]byte{}
	for i := 0; i < len(hashes); i++ {
		if i == s.begin && s.begin < s.end {
			acc := hashes[i]
			for j := i + 1; j < s.end; j++ {
				acc = ih.HashChildren(hashes[j], acc)
			}
			out = append(out, acc)
			i = s.end - 1
			continue
		}
		out = append(out, hashes[i])
	}
	return out
}

// subtreeVectorRow is one start = 0 row of TestSubtreeInclusionProofVectors:
// the RFC 9162 inclusion path PATH(index, D[0:size]) over d[i] = i.
type subtreeVectorRow struct {
	index, size uint64
}

// subtreeVectorRows is the deterministic subset of the start = 0 rows of
// TestSubtreeInclusionProofVectors that the fixture lists, in upstream's row
// order (size ascending, then index ascending): for every tree size n from 1
// to 130 the indexes 0, n / 2 and n - 1 (integer division, duplicates
// dropped), and every index of the size-130 tree.
func subtreeVectorRows() []subtreeVectorRow {
	var rows []subtreeVectorRow
	for n := uint64(1); n <= subtreeVectorMax; n++ {
		for i := uint64(0); i < n; i++ {
			if n == subtreeVectorMax || i == 0 || i == n/2 || i == n-1 {
				rows = append(rows, subtreeVectorRow{i, n})
			}
		}
	}
	return rows
}

func subtreeVectorCaseName(r subtreeVectorRow) string {
	return fmt.Sprintf("%s TestSubtreeInclusionProofVectors row \"%d [0, %d)\" = RFC 9162 PATH(%d, D[0:%d]) over one-byte leaves d[i] = i (derived; the full row set reproduces the published digest)",
		pVectors, r.index, r.size, r.index, r.size)
}

var subtreeVectorTreeName = pVectors + ":34-42 subtreeVectorTree, 130 one-byte leaves d[i] = i (root = MTH(D[0:130]), the \"[0, 130)\" row of TestSubtreeHashVectors; derived)"

func build() *Fixture {
	f := &Fixture{
		Implementation: implModule,
		Version:        implVersion,
		License:        implLicense,
		Sources:        sources,
		HashChecks:     []HashCheck{},
		Trees:          []Tree{},
		Inclusion:      []Inclusion{},
		Consistency:    []Consistency{},
		Deviations:     []string{},
		Discrepancies:  []string{},
	}
	b := &builder{f: f, consSeen: map[string]bool{}}

	f.EmptyRoot = sp(x(EmptyRootHash()))

	// ---- hash checks -------------------------------------------------------
	for _, v := range rfc6962TestVectors {
		switch v.kind {
		case "leaf":
			b.leafCheck(fmt.Sprintf("%s TestRFC6962Hasher %q", pRFC, v.desc), v.leaf, mustHex(v.want))
		case "node":
			b.nodeCheck(fmt.Sprintf("%s TestRFC6962Hasher %q (4-byte children %q, %q)", pRFC, v.desc, v.left, v.right), v.left, v.right, mustHex(v.want))
		}
	}
	nh := NodeHashes()
	inputs := LeafInputs()
	for i, h := range nh[0] {
		b.leafCheck(fmt.Sprintf("%s NodeHashes[0][%d] = leaf hash of LeafInputs[%d]", pConst, i, i), inputs[i], h)
	}
	for l := 1; l < len(nh); l++ {
		for i, h := range nh[l] {
			b.nodeCheck(fmt.Sprintf("%s NodeHashes[%d][%d] = node(NodeHashes[%d][%d], NodeHashes[%d][%d])", pConst, l, i, l-1, 2*i, l-1, 2*i+1),
				nh[l-1][2*i], nh[l-1][2*i+1], h)
		}
	}
	dataHash, _ := singleEntryCases(ih)
	b.leafCheck(pVerify+" TestVerifyInclusionSingleEntry leaf hash of \"data\" (derived; the same value is a literal in testdata/inclusion/single-entry)", []byte("data"), dataHash)
	for i, v := range ctCppLeaves {
		if i < 2 {
			continue // "" and "00" are NodeHashes[0][0] and [0][1].
		}
		b.leafCheck(fmt.Sprintf("%s/tree_hasher_test.cc sha256_leaves[%d] (%d-byte input)", pCtCpp, i, v.inputLength), mustHex(v.input), mustHex(v.output))
	}
	for i, v := range ctCppNodes {
		b.nodeCheck(fmt.Sprintf("%s/tree_hasher_test.cc sha256_nodes[%d]", pCtCpp, i), mustHex(v.left), mustHex(v.right), mustHex(v.output))
	}
	b.leafCheck(pCtCpp+"/merkle_tree_test.cc VerifierCheck leaf hash of data \"WrongLeaf\" (derived)", []byte(ctCppWrongLeaf), ih.HashLeaf([]byte(ctCppWrongLeaf)))
	b.leafCheck(pCtPy+" MerkleVerifierTest real CT log leaf: raw_hex_leaf -> leaf_hash", mustHex(ctPyRawHexLeaf), mustHex(ctPyLeafHash))
	b.leafCheck(pCtPy+" MerkleVerifierTest leaf hash of ones (32 bytes of 0x11, derived)", mustHex(ctPyOnes), ih.HashLeaf(mustHex(ctPyOnes)))

	// ---- trees -------------------------------------------------------------
	rh := RootHashes()
	for n := 0; n <= len(inputs); n++ {
		b.tree(fmt.Sprintf("%s RootHashes()[%d] over LeafInputs()[:%d] (leaf hashes are NodeHashes()[0])", pConst, n, n),
			inputs[:n], nh[0][:n], rh[n])
	}
	for _, tc := range getRootHashGolden {
		if tc.size == 0 {
			continue // upstream expects nil from compact.Range for size 0, not a tree hash; see notes
		}
		// The rule must describe upstream's scheme (compact/range_test.go:472)
		// for every leaf of the tree.
		rule := LeafDataRule{Encoding: "u16le", First: 0}
		for i := 0; i < tc.size; i++ {
			d, err := ruleLeafData(&rule, uint64(i))
			if err != nil || !bytes.Equal(d, goldenLeafData(i)) {
				panic(fmt.Sprintf("golden leaf %d: u16le rule %x != upstream %x (%v)", i, d, goldenLeafData(i), err))
			}
		}
		b.treeRule(fmt.Sprintf("%s size %d root", pGolden, tc.size), rule, uint64(tc.size), b64(tc.wantRoot))
		for _, n := range tc.wantNodes {
			begin := n.index << n.level
			end := uint64(tc.size)
			if begin == 0 {
				continue // covers the whole tree: equal to the root above
			}
			b.treeRule(fmt.Sprintf("%s size %d ephemeral node {level %d, index %d} = MTH(D[%d:%d])", pGolden, tc.size, n.level, n.index, begin, end),
				LeafDataRule{Encoding: "u16le", First: begin}, end-begin, b64(n.hash))
		}
	}
	pyLeaves := make([][]byte, len(ctPyAllNodesLeaves))
	pyHashes := make([][]byte, len(ctPyAllNodesLeaves))
	for i, s := range ctPyAllNodesLeaves {
		pyLeaves[i] = mustHex(s)
		pyHashes[i] = ih.HashLeaf(pyLeaves[i])
	}
	for n := 1; n <= len(pyLeaves); n++ {
		b.tree(fmt.Sprintf("%s all_nodes_all_tree_sizes_up_to_4 leaves aa bb cc dd, size %d (root derived by refRootHash)", pCtPy, n),
			pyLeaves[:n], pyHashes[:n], refRootHash(pyLeaves[:n], ih))
	}
	{ // python/ct/crypto/merkle_test.py:80-86 test_hash_full_tree
		var leaves, hashes [][]byte
		for _, c := range []byte(ctPyHashFullTreeLeaves) {
			leaves = append(leaves, []byte{c})
			hashes = append(hashes, ih.HashLeaf([]byte{c}))
		}
		root := ctPyHashFullTreeRoot(ih)
		if !bytes.Equal(root, refRootHash(leaves, ih)) {
			panic("test_hash_full_tree formula root is not the RFC 9162 MTH of abcde")
		}
		b.tree(pCtPy+":80-86 TreeHasherTest.test_hash_full_tree leaves \"abcde\" (five one-byte leaves 61..65; root derived by the test's formula h(h(h(l(), l()), h(l(), l())), l()))",
			leaves, hashes, root)
	}
	tiCases := proofTestInclusionCases()
	tcCases := proofTestConsistencyCases()
	tiEntries := genEntries(proofTestEntries())
	tiTreeSizes := map[uint64]bool{}
	for _, tc := range tiCases {
		if tc.wantErr || tc.size <= generatedMaxSize || tiTreeSizes[tc.size] {
			continue // sizes 1..16 are the generated: trees below, with the same leaves and roots
		}
		tiTreeSizes[tc.size] = true
		hashes := make([][]byte, tc.size)
		for i := range hashes {
			hashes[i] = ih.HashLeaf(tiEntries[i])
		}
		b.tree(proofTestInclusionTreeName(tc.size), tiEntries[:tc.size], hashes, refRootHash(tiEntries[:tc.size], ih))
	}
	genAll := genEntries(generatedEntries)
	genTree := testonly.New(rfc6962.DefaultHasher)
	genTree.AppendData(genAll...)
	for n := uint64(1); n <= generatedMaxSize; n++ {
		hashes := make([][]byte, n)
		for i := uint64(0); i < n; i++ {
			hashes[i] = genTree.LeafHash(i)
		}
		b.tree(fmt.Sprintf("%s size %d", pGenerated, n), genAll[:n], hashes, genTree.HashAt(n))
	}
	for _, n := range generatedConsistencySizes {
		if n <= generatedMaxSize {
			continue
		}
		root := genTree.HashAt(n)
		if !bytes.Equal(root, refRootHash(genAll[:n], ih)) {
			panic(fmt.Sprintf("generated size %d: testonly.Tree root differs from refRootHash", n))
		}
		b.treeRule(generatedRuleTreeName(n), LeafDataRule{Encoding: "decimal_ascii", First: 0}, n, root)
	}
	svEntries := subtreeVectorEntries()
	{
		hashes := make([][]byte, len(svEntries))
		for i, e := range svEntries {
			hashes[i] = ih.HashLeaf(e)
		}
		b.tree(subtreeVectorTreeName, svEntries, hashes, refRootHash(svEntries, ih))
	}

	// ---- inclusion ---------------------------------------------------------
	published := map[[2]uint64]bool{}
	for i := 1; i < 6; i++ { // verify_test.go:320 "i = 0 is an invalid path."
		p := inclusionProofs[i]
		idx := p.leaf - 1
		published[[2]uint64{idx, p.size}] = true
		leafHash := ih.HashLeaf(leaves[p.leaf-1])
		root := roots[p.size-1]
		label := fmt.Sprintf("%s inclusionProofs[%d] {leaf %d, size %d} (index %d)", pVerify, i, p.leaf, p.size, idx)
		b.incl(label+": happy path", leafHash, idx, p.size, p.proof, root, "valid")
		for _, pr := range corruptInclusionProof(idx, p.size, p.proof, root, leafHash) {
			b.incl(label+": corruptInclusionProof "+pr.desc, pr.leafHash, pr.leafIndex, pr.treeSize, pr.proof, pr.root, "invalid")
		}
		trLabel := fmt.Sprintf("%s verifierCheck inclusionProofs[%d] {leaf %d, size %d} (index %d)", pTrillian, i, p.leaf, p.size, idx)
		for j, wrong := range trillianReplaceWithEmptyTreeHash(append([][]byte(nil), p.proof...)) {
			b.incl(fmt.Sprintf("%s: proof[%d] replaced by sha256EmptyTreeHash (also ct-cpp VerifierCheck)", trLabel, j), leafHash, idx, p.size, wrong, root, "invalid")
		}
		b.incl(fmt.Sprintf("%s/merkle_tree_test.cc VerifierCheck kSHA256Paths[%d] {leaf %d (1-based), size %d} (index %d): wrong leaf, leaf hash of data \"WrongLeaf\"", pCtCpp, i, p.leaf, p.size, idx),
			ih.HashLeaf([]byte(ctCppWrongLeaf)), idx, p.size, p.proof, root, "invalid")
	}
	for _, p := range verifyInclusionProbes {
		label := fmt.Sprintf("%s TestVerifyInclusion probe:%d:%d", pVerify, p.index, p.size)
		b.incl(label+" leafHash=sha256SomeHash root=empty bytes", sha256SomeHash, p.index, p.size, [][]byte{}, []byte{}, "invalid")
		b.incl(label+" leafHash=empty bytes root=sha256EmptyTreeHash", []byte{}, p.index, p.size, [][]byte{}, sha256EmptyTreeHash, "invalid")
		b.incl(label+" leafHash=sha256SomeHash root=sha256EmptyTreeHash", sha256SomeHash, p.index, p.size, [][]byte{}, sha256EmptyTreeHash, "invalid")
	}
	_, se := singleEntryCases(ih)
	for i, tc := range se {
		exp := "valid"
		if tc.wantErr {
			exp = "invalid"
		}
		b.incl(fmt.Sprintf("%s TestVerifyInclusionSingleEntry test:%d (leaf hash of \"data\" or empty bytes)", pVerify, i), tc.leaf, 0, 1, [][]byte{}, tc.root, exp)
	}
	for _, tc := range refInclusionProofVectors {
		if published[[2]uint64{tc.index, tc.size}] {
			continue // same index, size and path as a verify_test.go inclusionProofs entry
		}
		b.incl(fmt.Sprintf("%s TestRefInclusionProof %d:%d over LeafInputs (root is RootHashes()[%d])", pRef, tc.index, tc.size, tc.size),
			nh[0][tc.index], tc.index, tc.size, tc.want, rh[tc.size], "none")
	}
	for _, p := range trillianInvalidPathProbes {
		b.incl(fmt.Sprintf("%s TestVerifyInclusionProof %s (index %d, size %d, root empty bytes, leafHash 0x01)", pTrillian, p.desc, p.index, p.size),
			p.leaf, uint64(p.index), uint64(p.size), [][]byte{}, p.root, "invalid")
	}
	for _, p := range ctCppVerifyPathProbes {
		root, rootDesc := []byte{}, "empty string"
		if p.rootIsEmptyTree {
			root, rootDesc = sha256EmptyTreeHash, "kSHA256EmptyTreeHash"
		}
		b.incl(fmt.Sprintf("%s/merkle_tree_test.cc:%d VerifyPath invalid path (leaf %d 1-based = index %d, size %d, root %s, data \"\")", pCtCpp, p.line, p.leaf1Based, p.leaf1Based-1, p.size, rootDesc),
			nh[0][0], p.leaf1Based-1, p.size, [][]byte{}, root, "invalid")
	}

	// ct-python MerkleVerifierTest.
	auditPath := make([][]byte, len(ctPySha256AuditPath))
	for i, s := range ctPySha256AuditPath {
		auditPath[i] = mustHex(s)
	}
	pyLeafHash, pyRoot := mustHex(ctPyLeafHash), mustHex(ctPyExpectedRootHash)
	ones, zeros := mustHex(ctPyOnes), mustHex(ctPyZeros)
	b.incl(pCtPy+" test_verify_leaf_inclusion_good_proof / test_calculate_root_hash_good_proof (real CT log, leaf 848049 of 3630887)",
		pyLeafHash, ctPyLeafIndex, ctPyTreeSize, auditPath, pyRoot, "valid")
	b.incl(pCtPy+" test_verify_leaf_inclusion_single_node_in_tree (root = leaf hash, size 1)",
		pyLeafHash, 0, 1, [][]byte{}, pyLeafHash, "valid")
	b.incl(pCtPy+" test_verify_leaf_inclusion_bad_proof (root = zeros)",
		pyLeafHash, ctPyLeafIndex, ctPyTreeSize, auditPath, zeros, "invalid")
	b.incl(pCtPy+" test_calculate_root_too_short_proof (leaf_index + 2^(len(path)+1))",
		pyLeafHash, ctPyLeafIndex+(uint64(1)<<(len(auditPath)+1)), ctPyTreeSize, auditPath, pyRoot, "invalid")
	b.incl(pCtPy+" test_verify_leaf_inclusion_incorrect_length_proof too long (leaf ones, index 0, size 4, path zeros x3, root zeros)",
		ih.HashLeaf(ones), 0, 4, [][]byte{zeros, zeros, zeros}, zeros, "invalid")
	b.incl(pCtPy+" test_verify_leaf_inclusion_incorrect_length_proof too short (leaf ones, index 0, size 4, path zeros x1, root zeros)",
		ih.HashLeaf(ones), 0, 4, [][]byte{zeros}, zeros, "invalid")
	hS1 := ih.HashLeaf(ones)
	{ // lines 398-411
		hC3 := ih.HashChildren(zeros, hS1)
		hC2 := ih.HashChildren(zeros, hC3)
		hRoot := ih.HashChildren(zeros, hC2)
		b.incl(pCtPy+" test_verify_leaf_inclusion_rightmost_node_in_tree (index 7, size 8, path zeros x3; root derived)",
			hS1, 7, 8, [][]byte{zeros, zeros, zeros}, hRoot, "valid")
	}
	{ // lines 413-424
		hRoot := ih.HashChildren(zeros, hS1)
		b.incl(pCtPy+" test_verify_leaf_inclusion_rightmost_node_in_unbalanced_odd_tree (index 4, size 5, path zeros x1; root derived)",
			hS1, 4, 5, [][]byte{zeros}, hRoot, "valid")
	}
	{ // lines 426-439
		hL2 := ih.HashChildren(zeros, hS1)
		hRoot := ih.HashChildren(zeros, hL2)
		b.incl(pCtPy+" test_verify_leaf_inclusion_rightmost_node_in_unbalanced_tree_odd_node (index 5, size 6, path zeros x2; root derived)",
			hS1, 5, 6, [][]byte{zeros, zeros}, hRoot, "valid")
	}
	{ // lines 441-454
		hL2 := ih.HashChildren(hS1, zeros)
		hRoot := ih.HashChildren(zeros, hL2)
		b.incl(pCtPy+" test_verify_leaf_inclusion_rightmost_node_in_unbalanced_even_tree (index 4, size 6, path zeros x2; root derived)",
			hS1, 4, 6, [][]byte{zeros, zeros}, hRoot, "valid")
	}
	{ // lines 465-497, proofs_per_tree_size at 470-481
		lh := pyHashes
		hc := ih.HashChildren
		proofsPerTreeSize := map[int][][][]byte{
			1: {{}},
			2: {{lh[1]}, {lh[0]}},
			3: {{lh[1], lh[2]}, // leaf 0
				{lh[0], lh[2]},      // leaf 1
				{hc(lh[0], lh[1])}}, // leaf 2
			4: {{lh[1], hc(lh[2], lh[3])}, // leaf 0
				{lh[0], hc(lh[2], lh[3])}, // leaf 1
				{lh[3], hc(lh[0], lh[1])}, // leaf 2
				{lh[2], hc(lh[0], lh[1])}, // leaf 3
			},
		}
		for size := 1; size <= 4; size++ {
			root := refRootHash(pyLeaves[:size], ih)
			for j := 0; j < size; j++ {
				b.incl(fmt.Sprintf("%s test_verify_leaf_inclusion_all_nodes_all_tree_sizes_up_to_4 size %d leaf %d (path and root derived)", pCtPy, size, j),
					lh[j], uint64(j), uint64(size), proofsPerTreeSize[size][j], root, "valid")
			}
		}
	}

	// proof/proof_test.go TestInclusion: the upstream node-ID shapes as
	// hash-level proofs over genEntries. The valid rows carry
	// upstream_expectation "none" (the test asserts node IDs and never runs
	// a verifier); the wantErr rows (index >= size) carry "invalid".
	seenTI := map[string]bool{}
	for _, tc := range tiCases {
		name := proofTestInclusionName(tc)
		if seenTI[name] {
			continue // lines 92-95 repeat 7:1 and 7:3 from lines 77-82 with the same want
		}
		seenTI[name] = true
		leafHash := ih.HashLeaf(tiEntries[tc.index])
		root := refRootHash(tiEntries[:tc.size], ih)
		if tc.wantErr {
			b.incl(name, leafHash, tc.index, tc.size, [][]byte{}, root, "invalid")
			continue
		}
		path := shapePath(tc.want, tiEntries, tc.size)
		if !slices.EqualFunc(path, refInclusionProof(tiEntries[:tc.size], tc.index, ih), bytes.Equal) {
			panic(fmt.Sprintf("TestInclusion/%d:%d: path from the upstream node IDs differs from the reference refInclusionProof", tc.size, tc.index))
		}
		b.inclIDs(name, leafHash, tc.index, tc.size, path, root, "none", tc.want.IDs)
	}

	// generated: the implementation's own prover over genEntries.
	for n := uint64(1); n <= generatedMaxSize; n++ {
		root := genTree.HashAt(n)
		for i := uint64(0); i < n; i++ {
			path, err := genTree.InclusionProof(i, n)
			if err != nil {
				panic(err)
			}
			if !slices.EqualFunc(path, refInclusionProof(genAll[:n], i, ih), bytes.Equal) {
				panic(fmt.Sprintf("generated inclusion %d of %d: testonly.Tree path differs from refInclusionProof", i, n))
			}
			nodes, err := proof.Inclusion(i, n)
			if err != nil {
				panic(err)
			}
			b.inclIDs(fmt.Sprintf("%s size %d index %d (path from testonly.Tree.InclusionProof, subtrees from proof.Inclusion)", pGenerated, n, i),
				genTree.LeafHash(i), i, n, nonNil(path), root, "none", nodes.IDs)
		}
	}

	// generated: a node that is not 32 bytes, with the root recomputed so the
	// chain holds: only the node-length check that the version under test
	// added (proof/verify.go:100-102) refuses it.
	{
		p, err := genTree.InclusionProof(0, 2)
		if err != nil {
			panic(err)
		}
		short := p[0][:31]
		root := ih.HashChildren(genTree.LeafHash(0), short)
		if !ours.RFC9162.VerifyInclusion(genTree.LeafHash(0), 0, 2, [][]byte{short}, root) || ours.RFC9162.VerifyInclusionHashes(genTree.LeafHash(0), 0, 2, [][]byte{short}, root) {
			panic("crafted inclusion: not a chain only the hash length check refuses")
		}
		b.incl(craftedInclusionName, genTree.LeafHash(0), 0, 2, [][]byte{short}, root, "invalid")
	}

	// main testonly/vectors_test.go TestSubtreeInclusionProofVectors: the
	// start = 0 rows of subtreeVectorRows, derived with the verbatim reference
	// functions. The test compares one digest over all rows and never runs a
	// verifier, so upstream_expectation is "none".
	for _, r := range subtreeVectorRows() {
		entries := svEntries[:r.size]
		b.incl(subtreeVectorCaseName(r), ih.HashLeaf(entries[r.index]), r.index, r.size,
			nonNil(refInclusionProof(entries, r.index, ih)), refRootHash(entries, ih), "none")
	}

	b.consistency(tcCases, tiEntries, genTree, genAll)

	discrepancy := func(name string, valid bool, rfcValid *bool, expectation, section string) {
		if rfcValid != nil {
			f.Discrepancies = append(f.Discrepancies, fmt.Sprintf("%s: implementation verdict valid=%v, RFC 9162 section %s valid=%v", name, valid, section, *rfcValid))
		}
		if expectation != "none" && (expectation == "valid") != valid {
			f.Discrepancies = append(f.Discrepancies, fmt.Sprintf("%s: upstream expects %s, implementation verdict valid=%v", name, expectation, valid))
		}
	}
	for _, c := range f.Inclusion {
		discrepancy(c.Name, c.Valid, c.RFC9162Valid, c.UpstreamExpectation, "2.1.3.2")
	}
	for _, c := range f.Consistency {
		discrepancy(c.Name, c.Valid, c.RFC9162Valid, c.UpstreamExpectation, "2.1.4.2")
	}
	f.Deviations = deviations(f)
	f.Notes = strings.Join(notes(f), " ")
	return f
}

// proofTestEntries is the number of genEntries leaves the proof_test.go
// shapes need.
func proofTestEntries() uint64 {
	var max uint64
	for _, tc := range proofTestInclusionCases() {
		max = maxU(max, tc.size, tc.index+1)
	}
	for _, tc := range proofTestConsistencyCases() {
		max = maxU(max, tc.size1, tc.size2)
	}
	return max
}

func maxU(a uint64, bs ...uint64) uint64 {
	for _, b := range bs {
		if b > a {
			a = b
		}
	}
	return a
}

// craftedInclusionName names the one inclusion case whose only fault is a
// node's length.
const craftedInclusionName = pGenerated + " refusal: inclusion 0 of 2 with its one node cut to 31 bytes and the root recomputed from it (only the node's length is wrong)"

func generatedRuleTreeName(n uint64) string {
	return fmt.Sprintf("%s size %d (leaf_data_rule decimal_ascii: leaf i is strconv.Itoa(i))", pGenerated, n)
}

// generatedConsistencyName names one generated: consistency proof.
func generatedConsistencyName(m, n uint64) string {
	return fmt.Sprintf("%s consistency %d to %d (testonly.Tree.ConsistencyProof; subtrees proof.Consistency)", pGenerated, m, n)
}

// refusalPairs are the (m, n) of the generated: refusals: a few shapes of
// each kind, m a power of 2 or not, the old tree on or off the new tree's
// left border.
var refusalPairs = [][2]uint64{{1, 2}, {1, 17}, {2, 5}, {3, 7}, {4, 8}, {6, 8}, {7, 16}, {12, 17}, {16, 17}, {31, 64}, {100, 257}, {255, 1000}}

// consistency adds the consistency section: the pin's testdata, the
// proof_test.go TestConsistency shapes, the lineage's probes and
// corruptions, then the generated: proofs and refusals.
func (b *builder) consistency(tcCases []proofConsistencyCase, tcEntries [][]byte, genTree *testonly.Tree, genAll [][]byte) {
	// The pin's testdata/consistency, in file order.
	files, err := upstreamFiles("consistency")
	if err != nil {
		panic(err)
	}
	for _, rel := range files {
		var p upstreamConsistencyProbe
		if err := readUpstream(rel, &p); err != nil {
			panic(fmt.Sprintf("%s: %v", rel, err))
		}
		exp := "valid"
		if p.WantError {
			exp = "invalid"
		}
		b.cons(testdataConsistencyName(rel, p.Desc), p.Size1, p.Size2, p.Root1, p.Root2, nonNil(p.Proof), exp, nil)
	}

	// proof/proof_test.go TestConsistency: the upstream node-ID shapes as
	// hash-level proofs over genEntries, the IDs as subtrees. The valid rows
	// carry upstream_expectation "none" (the test asserts node IDs and never
	// runs a verifier); the error rows carry "invalid".
	for _, tc := range tcCases {
		root1, root2 := refRootHash(tcEntries[:tc.size1], ih), refRootHash(tcEntries[:tc.size2], ih)
		if tc.wantErr {
			b.cons(proofTestConsistencyName(tc), tc.size1, tc.size2, root1, root2, [][]byte{}, "invalid", nil)
			continue
		}
		path := shapePath(tc.want, tcEntries, tc.size2)
		if !slices.EqualFunc(path, nonNil(refConsistencyProof(tcEntries[:tc.size2], tc.size2, tc.size1, ih, true)), bytes.Equal) {
			panic(fmt.Sprintf("TestConsistency/%d:%d: path from the upstream node IDs differs from refConsistencyProof", tc.size1, tc.size2))
		}
		b.cons(proofTestConsistencyName(tc), tc.size1, tc.size2, root1, root2, path, "none", tc.want.IDs)
	}

	// The lineage: what its tests assert that the cases above do not.
	for _, p := range trillianVerifyConsistencyProbes() {
		b.consOnce(fmt.Sprintf("%s TestVerifyConsistencyProof %d to %d, %s", pTrillian, p.size1, p.size2, p.desc), p)
	}
	for i, cp := range consistencyProofs[:4] { // trillian v1.0.1 has the first four (lines 76-99)
		root1, root2 := roots[cp.size1-1], roots[cp.size2-1]
		probes := []lineageConsistencyProbe{collect(cp.size1, cp.size2, root1, root2, cp.proof, true, "original proof (line 210)")}
		if len(cp.proof) > 0 {
			probes = trillianVerifierConsistencyCheck(cp.size1, cp.size2, root1, root2, append([][]byte{}, cp.proof...))
		}
		for _, p := range probes {
			b.consOnce(fmt.Sprintf("%s verifierConsistencyCheck consistencyProofs[%d] {%d, %d}: %s", pTrillian, i, cp.size1, cp.size2, p.desc), p)
		}
	}
	for _, p := range ctCppVerifyConsistencyProbes() {
		b.consOnce(fmt.Sprintf("%s/merkle_tree_test.cc VerifyConsistencyProof %d to %d, %s", pCtCpp, p.size1, p.size2, p.desc), p)
	}
	for i, cp := range consistencyProofs[:4] { // kSHA256Proofs, merkle_tree_test.cc:596-617
		root1, root2 := roots[cp.size1-1], roots[cp.size2-1]
		probes := []lineageConsistencyProbe{collect(cp.size1, cp.size2, root1, root2, cp.proof, true, "original proof (line 732)")}
		if len(cp.proof) > 0 {
			probes = ctCppVerifierConsistencyCheck(cp.size1, cp.size2, root1, root2, cp.proof)
		}
		for _, p := range probes {
			b.consOnce(fmt.Sprintf("%s/merkle_tree_test.cc VerifierConsistencyCheck kSHA256Proofs[%d] {%d, %d}: %s", pCtCpp, i, cp.size1, cp.size2, p.desc), p)
		}
	}
	for _, t := range append(append([]ctPyConsistencyProof{}, ctPySha256Proofs...), ctPyConsistencyTests...) {
		path := make([][]byte, len(t.proof))
		for i, h := range t.proof {
			path[i] = mustHex(h)
		}
		b.consOnce(fmt.Sprintf("%s %s: %d to %d", pCtPy, t.test, t.oldSize, t.newSize),
			lineageConsistencyProbe{t.oldSize, t.newSize, mustHex(t.oldRoot), mustHex(t.newRoot), path, t.accepts, t.test})
	}

	// generated: every 0 < m <= n for the sizes of generatedConsistencySizes,
	// from testonly.Tree over genEntries, each path checked against the
	// verbatim refConsistencyProof, the subtrees from proof.Consistency.
	for _, n := range generatedConsistencySizes {
		for m := uint64(1); m <= n; m++ {
			if !generatedConsistencyFrom(m, n) {
				continue
			}
			path, err := genTree.ConsistencyProof(m, n)
			if err != nil {
				panic(err)
			}
			if !slices.EqualFunc(nonNil(path), nonNil(refConsistencyProof(genAll[:n], n, m, ih, true)), bytes.Equal) {
				panic(fmt.Sprintf("generated consistency %d to %d: testonly.Tree path differs from refConsistencyProof", m, n))
			}
			nodes, err := proof.Consistency(m, n)
			if err != nil {
				panic(err)
			}
			b.cons(generatedConsistencyName(m, n), m, n, genTree.HashAt(m), genTree.HashAt(n), nonNil(path), "none", nodes.IDs)
		}
	}

	// generated: refusals, each a change to one generated proof.
	empty := ih.EmptyRoot()
	seenN := map[uint64]bool{}
	for _, mn := range refusalPairs {
		m, n := mn[0], mn[1]
		p, err := genTree.ConsistencyProof(m, n)
		if err != nil || len(p) == 0 {
			panic(fmt.Sprintf("refusal pair %d to %d: %v", m, n, err))
		}
		r1, r2 := genTree.HashAt(m), genTree.HashAt(n)
		name := func(what string) string {
			return fmt.Sprintf("%s refusal from consistency %d to %d: %s", pGenerated, m, n, what)
		}
		add := func(what string, s1, s2 uint64, root1, root2 []byte, path [][]byte) {
			if b.consSeen[consKey(s1, s2, root1, root2, path, "invalid")] {
				return
			}
			if ours.RFC9162.VerifyConsistencyHashes(s1, s2, path, root1, root2) {
				panic(name(what) + ": RFC 9162 accepts it")
			}
			b.cons(name(what), s1, s2, root1, root2, path, "invalid", nil)
		}
		if !seenN[n] {
			seenN[n] = true
			add(fmt.Sprintf("tree_size_1 = 0, root_1 the empty root, root_2 the real root of %d, empty path", n), 0, n, empty, r2, [][]byte{})
			add(fmt.Sprintf("tree_size_1 = 0, root_1 the empty root, root_2 the real root of %d, the path from %d", n, m), 0, n, empty, r2, p)
		}
		add("sizes swapped (tree_size_1 > tree_size_2), roots and path kept with their sizes", n, m, r2, r1, p)
		add(fmt.Sprintf("equal sizes %d with the path from %d", n, m), n, n, r2, r2, p)
		add(fmt.Sprintf("equal sizes %d with the path to %d", m, n), m, m, r1, r1, p)
		add("root_1 with one bit flipped", m, n, flipBit(r1, 0), r2, p)
		other := m + 1
		if m > 1 {
			other = m - 1
		}
		add(fmt.Sprintf("root_1 the real root of size %d", other), m, n, genTree.HashAt(other), r2, p)
		for i := range p {
			add(fmt.Sprintf("path[%d] with one bit flipped", i), m, n, r1, r2, replaceAt(p, i, flipBit(p[i], 0)))
		}
		add("first node dropped", m, n, r1, r2, p[1:])
		add("last node dropped", m, n, r1, r2, p[:len(p)-1])
		add("last node repeated at the end", m, n, r1, r2, append(append([][]byte{}, p...), p[len(p)-1]))
		add("root_1 prepended to the path", m, n, r1, r2, append([][]byte{r1}, p...))
		if len(p) > 1 && !bytes.Equal(p[0], p[1]) {
			add("first two nodes swapped", m, n, r1, r2, replaceAt(replaceAt(p, 0, p[1]), 1, p[0]))
			rev := make([][]byte, len(p))
			for i := range p {
				rev[i] = p[len(p)-1-i]
			}
			add("path reversed", m, n, r1, r2, rev)
		}
	}
	add := func(what string, m, n uint64, root1, root2 []byte, path [][]byte) {
		if !ours.RFC9162.VerifyConsistency(m, n, path, root1, root2) || ours.RFC9162.VerifyConsistencyHashes(m, n, path, root1, root2) {
			panic(what + ": not a chain only the hash length check refuses")
		}
		b.cons(fmt.Sprintf("%s refusal: %s", pGenerated, what), m, n, root1, root2, path, "invalid", nil)
	}
	{ // A node that is not 32 bytes, with root_2 recomputed so the chain holds.
		p, _ := genTree.ConsistencyProof(1, 2)
		short := p[0][:31]
		_, sr, _ := ours.RFC9162.ConsistencyFold(1, 2, [][]byte{short}, genTree.HashAt(1))
		add("consistency 1 to 2 with its one node cut to 31 bytes and root_2 recomputed from it (only the node's length is wrong)", 1, 2, genTree.HashAt(1), sr, [][]byte{short})
	}
	{ // A root_1 that is not 32 bytes, size1 a power of 2, root_2 recomputed.
		p, _ := genTree.ConsistencyProof(4, 8)
		long := append(append([]byte{}, genTree.HashAt(4)...), 0)
		_, sr, _ := ours.RFC9162.ConsistencyFold(4, 8, p, long)
		add("consistency 4 to 8 with root_1 extended to 33 bytes and root_2 recomputed from it (only root_1's length is wrong)", 4, 8, long, sr, p)
	}
}

// flipBit returns a copy of h with bit 0 of byte i flipped.
func flipBit(h []byte, i int) []byte {
	out := append([]byte{}, h...)
	out[i] ^= 1
	return out
}

// replaceAt returns a copy of p with node i replaced.
func replaceAt(p [][]byte, i int, node []byte) [][]byte {
	out := append([][]byte{}, p...)
	out[i] = node
	return out
}

// deviations lists where the implementation's verdict departs from RFC 9162.
func deviations(f *Fixture) []string {
	n := 0
	for _, c := range f.Consistency {
		if c.RFC9162Valid != nil {
			n++
		}
	}
	return []string{fmt.Sprintf("proof.VerifyConsistency with tree_size_1 == tree_size_2 accepts two equal roots and an empty path without checking the roots' length: RootFromConsistencyProof returns root_1 unchecked for equal sizes (proof/verify.go:156-160) and VerifyConsistency only compares it with root_2 (proof/verify.go:113-117), so equal roots of any length, even empty, are accepted. RFC 9162 compares SHA-256 hashes, so the %d such cases here (equal sizes 1, roots of 12, 10 and 0 bytes) carry rfc9162_valid false. Every other verdict in the file is RFC 9162's.", n)}
}

// notes describes the file; counts come from f.
func notes(f *Fixture) []string {
	count := func(prefix string) int {
		n := 0
		for _, c := range f.Consistency {
			if strings.HasPrefix(c.Name, prefix) {
				n++
			}
		}
		return n
	}
	generated := count(pGenerated + " consistency ")
	refusals := count(pGenerated + " refusal")
	var large []string
	for _, n := range generatedConsistencySizes {
		if n > spreadAbove {
			m := 0
			for _, c := range f.Consistency {
				if c.TreeSize2 == n && strings.HasPrefix(c.Name, pGenerated+" consistency ") {
					m++
				}
			}
			large = append(large, fmt.Sprintf("%d of %d", m, n))
		}
	}
	return []string{
		"Conformance: rfc6962.Hasher uses leaf = SHA-256(0x00 || data), node = SHA-256(0x01 || left || right), empty = SHA-256(\"\");",
		"the tree shape (testonly.Tree, compact.Range, and the reference refRootHash in testonly/reference_test.go) splits at the largest power of two smaller than n with no padding or duplication;",
		"proof.Inclusion / testonly.Tree.InclusionProof return the audit path bottom to top, and proof.Consistency / testonly.Tree.ConsistencyProof the RFC 9162 consistency path; proof.VerifyInclusion requires index < size and the exact path length (inner + border from decompInclProof), and proof.VerifyConsistency requires 0 < size1 <= size2 and the exact path length.",
		"Version: this file is for " + implModule + "@" + implVersion + " (main branch, commit 29b90f24a06d, untagged), the version tesserad and Tessera use. Since v0.0.2 it changed two things that matter here. Its CHANGELOG's 'consistency proofs from size1 = 0 to size2 != 0 now always fail': proof/verify.go:154-155 refuses tree_size_1 = 0 before anything else, 0 to 0 included, where v0.0.2 accepted 0 to n with an empty path and 0 to 0 with equal roots. And proof/verify.go now checks the length of every path node (checkProofSizes, lines 43-51, called at 100-102, 224-226 and 258-260) and, in consistency, of root_1 (lines 206-208). No upstream inclusion case changed verdict with it: none has a node of the wrong length whose chain still reaches its root; one generated refusal, below, does.",
		"The implementation is stricter than the RFC 9162 text in ways that never change a verdict for well-formed input: it rejects a leaf hash, a path node or a consistency root_1 whose length is not 32 before hashing (cases with 0-, 1-, 9-, 10-, 12-, 31- and 33-byte values exist here and are invalid, except as the deviation says).",
		"rfc9162_valid appears on no inclusion case: every inclusion verdict equals RFC 9162 section 2.1.3.2 applied to SHA-256 outputs (leaf hash, root and path elements of 32 bytes), which the interop program recomputes with its own transcription of the algorithm. Run on bytes of any length, the bare algorithm would accept exactly two inclusion cases: 'TestVerifyInclusionSingleEntry test:3' (index 0, size 1, empty leaf hash, empty root, empty path), because r = the empty leaf hash equals the empty root, and the generated refusal whose one node is cut to 31 bytes, with the root recomputed from it. They are invalid here because an empty string and 31 bytes are not SHA-256 hashes; proof.VerifyInclusion rejects a leaf hash, and since v0.0.2 a node, that is not 32 bytes. The second is the one inclusion case whose verdict differs between v0.0.2 (accepted) and this version.",
		"Consistency verdicts are compared with RFC 9162 section 2.1.4.2, transcribed in the interop program, read as the format defines: 0 < tree_size_1 <= tree_size_2, 32-byte roots and nodes, and for equal sizes an empty path and equal roots. They agree except for the equal-size cases of the deviation.",
		"Input shapes the consumer must accept: leaf_hash, root, root_1, root_2 and path elements are NOT always 32 bytes in the invalid cases (\"\" = empty bytes, \"01\", 9-byte \"WrongLeaf\" and \"WrongRoot\", 10-byte \"don't care\", 12-byte \"don't care 1\" and \"don't care 2\", 31 and 33 bytes); leaf_index can be 18446744073709551615 (uint64 wrap of index 0 minus 1, the corruptInclusionProof 'leafIndex - 1' case) or larger than tree_size; tree_size and tree_size_1 can be 0; tree_size_1 can exceed tree_size_2. A verifier that raises on such input should be treated as returning invalid.",
		"The 'RFC6962 Node' hash check hashes two 4-byte children (\"N123\", \"N456\"); an API restricted to 32-byte children cannot take it directly.",
		"Published versus generated: every name starting 'published:', 'trillian:', 'ct-cpp:' or 'ct-python:' is an upstream literal, an upstream JSON test file, or an upstream test case materialized by running the upstream logic (verbatim copies in the interop program's upstream_*.go files); values marked 'derived' are leaf or node hashes computed from upstream leaf data with the RFC prefixes, as the upstream test itself computes them.",
		"The 98 inclusion cases named 'published: proof/verify_test.go@v0.0.2' are exactly what TestVerifyInclusion and TestVerifyInclusionSingleEntry asserted at v0.0.2 (5 happy paths, 77 corruptInclusionProof probes, 12 invalid probes, 4 single-entry cases). This version's proof/verify_test.go has no literal tables: TestVerifyInclusionProbes (lines 81-131) reads the same 98 cases from testdata/inclusion, and the interop program matches them one for one.",
		"inclusionProofs[0] = {0, 0, nil} is skipped exactly as upstream skips it ('i = 0 is an invalid path', a 1-based leaf 0).",
		"TestRefInclusionProof publishes 7 paths; 5 are identical to inclusionProofs[1..5] and are not repeated, 2 (0:2 and 1:2) are included with upstream_expectation 'none' because that test only compares paths and never runs a verifier. TestRefConsistencyProof publishes 4 consistency paths, all among the testdata/consistency happy paths, and adds no case.",
		"compact/range_test.go TestGetRootHashGolden: 11 roots (sizes 10..65535, leaf i data = [i & 0xff, (i >> 8) & 0xff]) plus 11 ephemeral node hashes, each the RFC 9162 MTH of the leaf range D[index << level : size], included as their own trees; ephemeral nodes that cover the whole tree equal the root and are not repeated.",
		"These 22 golden trees give leaf_data_rule {\"encoding\": \"u16le\", \"first\": b} instead of listing leaves, with leaf_data and leaf_hashes null: leaf i, for i from first to first + tree_size - 1, has data = the 2 bytes [i & 0xff, (i >> 8) & 0xff] (little-endian; every i here is at most 65534, so this is exactly upstream's scheme) and leaf hash SHA-256(0x00 || data). A whole-tree entry has first = 0; the ephemeral node over D[b:size] has first = b and tree_size = size - b. Every published root is kept.",
		"Its size-0 entry expects compact.Range.GetRootHash to return nil for an empty range (upstream TODO to return EmptyRoot); that is an API quirk of compact.Range, not a tree hash, and is not included. testonly.Tree.HashAt(0) and rfc6962 EmptyRoot both return SHA-256(\"\").",
		"testonly.CompactTrees() is not included separately: every entry is a NodeHashes() value already covered by the node hash checks.",
		"proof/proof_test.go TestInclusion (lines 47-131) and TestConsistency (lines 327-413) publish node-ID shapes, not hashes: for 20 (size, index) and 25 (size1, size2) rows up to size 95 they assert which node IDs proof.Inclusion and proof.Consistency return and which of them fold into the ephemeral node (IDs[begin:end]), and that 5 and 4 error rows are rejected. Each row is materialized here over genEntries leaf data (leaf i = the ASCII decimal digits of i, testonly/tree_test.go:268-275): node ID (level, index) is the MTH of leaves [index << level, (index + 1) << level), IDs[begin:end] fold as acc = node(IDs[i], acc) from lower to upper levels, and the resulting path must equal the verbatim reference refInclusionProof or refConsistencyProof. The published IDs are the cases' subtrees. The valid rows have upstream_expectation 'none' (the tests never run a verifier); TestInclusion's 7:1 and 7:3 appear twice in its table (lines 77-82 and 92-95, same want) and once here.",
		"The error rows become invalid cases with an empty path: TestInclusion's 5 (size:index 0:0, 0:1, 1:2, 0:3, 7:8) with the leaf hash of genEntries[index] and the root of genEntries[:size] (SHA-256(\"\") for size 0), TestConsistency's 4 (5:0, 9:8, 0:5, 0:0) with the roots of genEntries[:size1] and genEntries[:size2], all upstream_expectation 'invalid'. Rows of size up to 16 share leaves and roots with the generated: trees; sizes 31 and 95 get their own trees, with roots derived by refRootHash.",
		"Apart from those shapes, upstream derives inclusion proofs for trees larger than 8 leaves only by comparing two of its own code paths (testonly.Tree.InclusionProof against refInclusionProof over genEntries(256) in testonly/tree_test.go, and in Trillian verifierCheck over 'data:%d' trees of sizes 1..70, 1024, 5050); no literal answers exist for them. The 'generated:' inclusion cases (16 trees, 136 inclusion proofs, sizes 1..16 over genEntries) are the implementation's own output, each path checked against refInclusionProof and given with its subtrees, proof.Inclusion's node IDs, with upstream_expectation 'none'.",
		"Consistency, published: the 98 cases named 'published: testdata/consistency/...' are this version's testdata/consistency files, read by proof/verify_test.go:185-235 TestVerifyConsistencyProbes, each with upstream_expectation from its wantErr: the 5 v0.0.2 consistencyProofs ({1,1}, {1,8}, {6,8}, {2,5}, {6,7} over LeafInputs), 79 corruptConsistencyProof probes of the four non-empty ones, and 14 fixed probes. The interop program regenerates them with v0.0.2's verbatim TestVerifyConsistency and corruptConsistencyProof: 95 come out the same; 'sizes are equal (zero) and proof is empty' and 'size1 is zero and does not equal size2', valid at v0.0.2, are wantErr now (the CHANGELOG change), and 'size1 is zero and size2 is not zero' was added with it.",
		fmt.Sprintf("Consistency, generated: %d proofs named 'generated: ... consistency m to n', from testonly.Tree over genEntries, each path checked against the verbatim refConsistencyProof, each with its subtrees, proof.Consistency's node IDs, and upstream_expectation 'none': every 0 < m <= n for n = 1..17, 31..33 and 63..65, and for n = 127..129, 255..257 and 1000 a spread of m (every m <= 9, the last ten, each power of two and its neighbours, n/2 and its neighbours, every multiple of 5: %s), to keep the file near 3 MB. Every n has its tree in the file: sizes 1..16 list their leaves, the larger ones give leaf_data_rule {\"encoding\": \"decimal_ascii\", \"first\": 0}, leaf i = the ASCII decimal digits of i, exactly genEntries.", generated, strings.Join(large, ", ")),
		fmt.Sprintf("Consistency, refused: %d cases named 'generated: ... refusal', each a change to a generated proof (12 shapes from 1 to 2 up to 255 to 1000, m a power of two or not): tree_size_1 = 0 with the real roots (empty path, or the proof's path), sizes swapped, equal sizes with a non-empty path, a wrong root_1 (one bit flipped, or the real root of another size), and the path with a node's bit flipped, its first or last node dropped, its last node repeated, root_1 prepended, its first two nodes swapped, or reversed. Two of them are chains that only a length check refuses: a node cut to 31 bytes and a root_1 of 33 bytes, each with root_2 recomputed so the RFC loop run on those bytes reaches it; the version under test refuses both (proof/verify.go:47, :207), trillian@v1.4.2's logverifier and v0.0.2 accept them. One inclusion case, also a generated refusal, does the same with a node of 31 bytes.", refusals),
		"Lineage: trillian v1.1.1 through v1.4.2 (the last release that still ships merkle/, deprecated in favour of transparency-dev/merkle) carry the same constants, inclusion and consistency vectors, corruptInclusionProof, corruptConsistencyProof, probes and compact goldens as transparency-dev/merkle@v0.0.2 (without its {6, 7} consistency proof), so they add nothing.",
		"trillian v1.0.1 to v1.1.0 used an older corruption set: replacing each inclusion path element by sha256EmptyTreeHash (10 'trillian:' cases) and invalid-path probes with a 1-byte leaf hash 0x01 (4 cases); in consistency, probes whose roots are the 10 bytes \"don't care\" (TestVerifyConsistencyProof, lines 346-399, 8 new cases, of which 0 to 0 and 0 to 1 'always consistent' it accepted) and a verifierConsistencyCheck (lines 208-297) whose corruptions from line 248 on pass the roots swapped, its 'swap roots' probe also doubling snapshot2 (29 new cases); its other probes duplicate v0.0.2 ones.",
		"The C++ certificate-transparency tests (origin of LeafInputs, the 8 roots, 6 paths and 4 consistency proofs, all identical to the Go values) add: 2 tree_hasher_test.cc hash checks, 'wrong leaf' as hashed data \"WrongLeaf\" for each of the 5 published proofs (the Go tests pass the 9 raw bytes as a hash, which only hits the length check), and 4 invalid-path probes that map to 0-based indexes (the VerifyPath probes with 1-based leaf 0 have no 0-based equivalent and are omitted); in consistency, VerifyConsistencyProof probes with empty-string roots (lines 850-874, 8 new cases; it expects 0 to 0, 0 to 1 and 1 to 1 to be accepted) and, from VerifierConsistencyCheck (lines 728-806), each node replaced by kSHA256EmptyTreeHash and the last node repeated (11 new cases).",
		"The Python tests in the same repository add a real CT log inclusion proof (leaf 848049 in a tree of 3630887, 22-hash path) with its raw MerkleTreeLeaf and leaf hash, its bad-root and out-of-range variants, too-long and too-short proofs, four rightmost-node proofs with synthetic siblings, and every proof for sizes 1..4 over leaves aa bb cc dd; roots and paths the Python test builds by formula are derived here with the RFC prefixes. Its negative-index probes are omitted (no unsigned equivalent). TreeHasherTest.test_hash_full_tree (lines 80-86) adds the 5-leaf tree over the one-byte leaves a, b, c, d, e, whose asserted root the test builds by the formula h(h(h(l(), l()), h(l(), l())), l()); that formula is the RFC 9162 MTH of 5 leaves (checked against refRootHash). In consistency (lines 256-342) it adds 7 cases: 0 to 1 and 3 to 3 with a 'bogus proof that should be ignored', which it accepts, and five refusals (equal sizes with different roots, a newer tree that is smaller, and bad or short proofs from 6 to 8); its sha256_proofs are the four v0.0.2 proofs and its 'proof too short' is testdata 2/truncated-proof.",
		"The lineage's consistency verifiers all accepted a consistency 'from' the empty tree (0 to n with an empty path, 0 to 0 with equal roots), and the Python one ignored the path for 0 to n and for equal sizes; those upstream expectations are kept, so they appear among the discrepancies.",
		"Also not included: proof/proof_test.go TestRehash, TestEphem and TestFindSubtrees (derived), compact/testdata/fuzz corpora (node ranges, no hashes), Trillian's VerifiedPrefixHashFromInclusionProof tests (a Trillian-only API), and this version's subtree proofs, a proof type outside RFC 9162 (proofs about a subtree [start, end) of the tree, from draft-ietf-plants-merkle-tree-certs): testdata/subtreeinclusion and testdata/subtreeconsistency (204 and 285 files), proof_test.go TestSubtreeInclusion and TestSubtreeConsistency, reference_test.go TestRefSubtreeConsistencyProof and cmd/proofgen.",
		"testonly/vectors_test.go:62-104 publishes two digests from the draft-ietf-plants-merkle-tree-certs 'Subtree Test Vectors' appendix, each a rolling SHA-256 over text rows for every valid subtree [start, end) with end <= 130 of the tree of one-byte leaves d[i] = i (validity per isSubtreeValid, testonly/tree.go:162-198): TestSubtreeHashVectors (" + subtreeHashVectorsWant + ", rows '[start, end) <hash>') and TestSubtreeInclusionProofVectors (" + subtreeInclusionProofVectorsWant + ", rows '<index> [start, end) <path...>').",
		"The interop program reproduces both digests over the full row sets three ways: with the implementation's own subtree API, as the tests call it (testonly.Tree.SubtreeHashAt and SubtreeInclusionProof), and reading the subtree [start, end) as the RFC 9162 tree over the leaf range D[start:end] (hash MTH(D[start:end]), path PATH(index - start, D[start:end])), once with the implementation (testonly.Tree over each leaf range) and once with the verbatim reference functions on crypto/sha256; all six computations give the published values.",
		fmt.Sprintf("The start = 0 rows are ordinary RFC 9162 values: the hash rows are the roots of every tree size 0..130, and the inclusion rows are every audit path of every leaf of sizes 1..130 (%d rows). The file lists a deterministic subset of those inclusion rows, %d cases named", subtreeVectorMax*(subtreeVectorMax+1)/2, len(subtreeVectorRows())) + " 'published: testonly/vectors_test.go TestSubtreeInclusionProofVectors row ...': for every size n from 1 to 130 the indexes 0, n / 2 and n - 1 (integer division, duplicates dropped), plus every index of the size-130 tree, with upstream_expectation 'none' (the test never runs a verifier); their roots cover every size 1..130, and the size-130 tree is listed with its 130 leaves.",
		"The start > 0 rows (subtrees that do not begin at leaf 0) are the draft's subtree semantics, not RFC 9162 tree roots or inclusion proofs; they are left out of the file and used only inside the two digests. Also not included from the same file: TestSubtreeConsistencyProofVectors (subtree consistency) and TestSubtreeCoveringVectors (proof.FindSubtrees ranges, no hashes).",
		"proof/verify.go:153's error for size2 < size1 prints the two sizes in swapped order (\"size2 (%d) < size1 (%d)\" given size1, size2); only the message is affected.",
		"The interop program is interop/go/transparency-dev-merkle/ in the truestamp_merkle repository, a standalone Go module, and this file is vectors/interop/transparency-dev-merkle.json there; from the program directory, 'go run . -fixtures ../../../vectors/interop/transparency-dev-merkle.json' checks the file and 'go run . -fixtures ../../../vectors/interop/transparency-dev-merkle.json -write' regenerates it, then checks it. The program checks every value against the implementation (rfc6962.DefaultHasher, testonly.Tree, compact.Range, proof.VerifyInclusion, proof.RootFromInclusionProof, proof.VerifyConsistency, proof.RootFromConsistencyProof, testonly.Tree's provers for every valid case whose tree is in this file, and proof.Inclusion / proof.Consistency node IDs, with Nodes.Rehash over compact.Range node hashes, for every case with subtrees), checks the verbatim copies against the importable testonly constants, reruns upstream's own golden, reference, TestInclusion, TestConsistency and v0.0.2 verifier assertions, matches the testdata JSON (embedded in the program), runs every case through trillian@v1.4.2 merkle/logverifier as a second verifier, and compares every verdict with its own RFC 9162 transcriptions.",
	}
}
