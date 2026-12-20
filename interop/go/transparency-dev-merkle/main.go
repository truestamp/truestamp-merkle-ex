// Copyright (c) 2025-2026 Truestamp, Inc.
// SPDX-License-Identifier: Apache-2.0

// Command transparency-dev-merkle checks truestamp_merkle's interop fixture
// for github.com/transparency-dev/merkle (the version pinned in go.mod) with
// that implementation's own functions and, with -write, first regenerates the
// fixture from the verbatim upstream literals and the implementation. With
// -ours it also checks truestamp_merkle's own known answers
// (vectors/merkle.json) with the implementation's functions.
//
// In the truestamp_merkle repository the program is
// interop/go/transparency-dev-merkle/ and its fixture is
// vectors/interop/transparency-dev-merkle.json. Its command line and result
// lines are ours.Main's. Apart from the two named files it reads nothing at run
// time: the upstream testdata it uses is embedded (testdata/upstream).
package main

import (
	"fmt"

	"github.com/truestamp/truestamp-merkle-ex/interop/go/ours"
)

const (
	implModule  = "github.com/transparency-dev/merkle"
	implVersion = "v0.0.3-0.20261202192759-29b90f24a06d"
	implLicense = "Apache-2.0"
)

// implID is the <module>@<version> of every result line.
const implID = implModule + "@" + implVersion

func main() {
	ours.Main(ours.Program{Name: "transparency-dev-merkle", ID: implID, Fixtures: checkFixtures, Ours: checkOurs})
}

// guard runs one part of the fixture check, turning a panic in it (a defect, or
// input no check anticipated) into one problem, so that the other parts still run.
func (c *checker) guard(what string, fn func()) {
	defer func() {
		if r := recover(); r != nil {
			c.fail("%s: panic: %v", what, r)
		}
	}()
	fn()
}

// checkFixtures builds the fixture, writes it to path first with write, and checks
// the file at path.
func checkFixtures(path string, write bool) (string, []string) {
	c := &checker{}
	if err := ours.Linked(implModule, implVersion); err != nil {
		c.fail("%v", err)
	}
	c.guard("upstream self-check", c.selfCheckUpstream)
	c.guard("vectors_test.go digests", c.checkSubtreeVectors)

	var f Fixture
	raw, problems := ours.ReadFixture(path, ours.Encode(build()), write, maxFixtureBytes, &f)
	c.errs = append(c.errs, problems...)
	if raw == nil {
		return "", c.errs
	}
	if f.Implementation != implModule || f.Version != implVersion || f.License != implLicense {
		c.fail("header: implementation %q version %q license %q, want %q %q %q", f.Implementation, f.Version, f.License, implModule, implVersion, implLicense)
	}

	c.guard("fixture values", func() { c.checkFixture(&f) })
	c.guard("proof_test.go TestInclusion cases", func() { c.checkProofTestInclusion(&f) })
	c.guard("proof_test.go TestConsistency cases", func() { c.checkProofTestConsistency(&f) })
	c.guard("vectors_test.go rows", func() { c.checkSubtreeVectorRows(&f) })
	c.guard("upstream testdata", func() { c.checkUpstreamTestdata(&f) })

	counts := fmt.Sprintf("%d hash checks, %d trees (%d published, %d generated; %d by leaf_data_rule; %d leaves); "+
		"%d inclusion cases (%d valid, %d invalid; %d published, %d generated; %d with subtrees); "+
		"%d consistency cases (%d valid, %d invalid; %d published, %d generated; %d with subtrees); "+
		"%d discrepancies, %d rfc9162_valid overrides; "+
		"proof.VerifyInclusion verdict matched by trillian@v1.4.2 logverifier %d/%d (accepted by it alone: %d with a node that is not 32 bytes) and by an RFC 9162 section 2.1.3.2 transcription %d/%d; "+
		"proof.VerifyConsistency verdict matched by trillian@v1.4.2 logverifier %d/%d (accepted by it alone: %d, of which %d from tree_size_1 = 0 and %d with a node or root_1 that is not 32 bytes) and by an RFC 9162 section 2.1.4.2 transcription %d/%d; "+
		"prover reproduced %d inclusion and %d consistency paths, Nodes.Rehash %d; "+
		"proof_test.go TestInclusion %d rows, %d cases, TestConsistency %d rows, %d cases; "+
		"testdata/inclusion %d/%d matched, testdata/consistency %d/%d listed and %d/%d regenerated from the v0.0.2 code (%d expectations changed, %d added since); "+
		"vectors_test.go digests %d/6 reproduced (TestSubtreeHashVectors over %d rows, TestSubtreeInclusionProofVectors over %d rows, %d with start = 0), %d start = 0 rows in the file; %d upstream literal checks; %d bytes",
		c.hashChecks, c.trees, c.publishedTrees, c.generatedTrees, c.ruleTrees, c.treeLeaves,
		c.inclusion, c.valid, c.invalid, c.publishedCases, c.generatedCases, c.inclSubtrees,
		c.consistency, c.consValid, c.consInvalid, c.consPublished, c.consGenerated, c.consSubtrees,
		c.discrepancies, c.overrides(&f),
		c.trillianAgreed, c.inclusion, c.trillianSize, c.rfcAgreed, c.inclusion,
		c.consTrillianAgreed, c.consistency, c.consTrillianEmpty+c.consTrillianSize, c.consTrillianEmpty, c.consTrillianSize, c.consRFCAgreed, c.consistency,
		c.proverConfirmed, c.consProverConfirmed, c.rehashConfirmed,
		c.tiRows, c.tiCases, c.tcRows, c.tcCases,
		c.mainMatched, c.mainFiles, c.consFilesListed, c.consFiles, c.consFilesRegenerated, c.consFiles, c.consFlipped, c.consAdded,
		c.svDigests, c.svHashRows, c.svProofRows, c.svStart0Rows, c.svCases,
		c.literalChecks, len(raw))
	return counts, c.errs
}

// maxFixtureBytes is the size budget of this fixture file (3.5 MB).
const maxFixtureBytes = 3_500_000

func (c *checker) overrides(f *Fixture) int {
	n := 0
	for _, in := range f.Inclusion {
		if in.RFC9162Valid != nil {
			n++
		}
	}
	for _, cc := range f.Consistency {
		if cc.RFC9162Valid != nil {
			n++
		}
	}
	return n
}
