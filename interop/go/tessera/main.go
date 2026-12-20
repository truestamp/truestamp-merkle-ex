// Copyright (c) 2025-2026 Truestamp, Inc.
// SPDX-License-Identifier: Apache-2.0

// Command tessera checks truestamp_merkle's interop fixture for
// github.com/transparency-dev/tessera (the version pinned in go.mod, the one
// tesserad uses): inclusion and consistency proofs built by Tessera's
// client.ProofBuilder from C2SP tlog-tiles hash tiles, and verified with
// github.com/transparency-dev/merkle's proof.VerifyInclusion and
// proof.VerifyConsistency, as Tessera clients do. With -write it first
// regenerates the fixture. With -ours it also checks truestamp_merkle's own
// known answers (vectors/merkle.json) with the same functions.
//
// In the truestamp_merkle repository the program is interop/go/tessera/ and its
// fixture is vectors/interop/tessera.json. Its command line and result lines
// are ours.Main's. Apart from the two named files it reads nothing at run time:
// Tessera's published test log is embedded (testdata/).
package main

import (
	"fmt"

	"github.com/truestamp/truestamp-merkle-ex/interop/go/ours"
)

const (
	implModule  = "github.com/transparency-dev/tessera"
	implVersion = "v1.0.3-0.20261216093414-6233b32447b0"
	implLicense = "Apache-2.0"

	// The verifier Tessera's clients use (client/client.go:405), pinned by
	// Tessera's own go.mod at the version above.
	merkleModule  = "github.com/transparency-dev/merkle"
	merkleVersion = "v0.0.3-0.20261202192759-29b90f24a06d"
)

// implID is the <module>@<version> of every result line.
const implID = implModule + "@" + implVersion

func main() {
	ours.Main(ours.Program{Name: "tessera", ID: implID, Fixtures: checkFixtures, Ours: checkOurs})
}

// checker collects the problems of the fixture phase, and its counts.
type checker struct {
	errs []string

	vendored, checkpoints, publishedTiles, bundles               int
	hashChecks, trees, ruleTrees, treeLeaves                     int
	inclusion, inclusionValid, consistency, consistencyValid     int
	published, generated, rfcAgreed, upstreamAsserted            int
	pathsRebuilt, subtreeLists, tileSetsChecked, fallbackProofs  int
	fallbackFetches, tilesCompared, rootsCompared, refPathsAgree int
	overrides, olderSizeProofs                                   int
}

func (c *checker) fail(format string, args ...any) {
	c.errs = append(c.errs, fmt.Sprintf(format, args...))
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
	c.guard("build info", func() {
		for _, err := range []error{ours.Linked(implModule, implVersion), ours.Linked(merkleModule, merkleVersion)} {
			if err != nil {
				c.fail("%v", err)
			}
		}
	})
	c.guard("vendored files", c.checkVendored)
	c.guard("published log", c.checkPublishedLog)
	built, err := build()
	if err != nil {
		return "", append(c.errs, "build: "+err.Error())
	}
	var f Fixture
	raw, problems := ours.ReadFixture(path, canonical(built), write, maxFixtureBytes, &f)
	c.errs = append(c.errs, problems...)
	if raw == nil {
		return "", c.errs
	}
	if f.Implementation != implModule || f.Version != implVersion || f.License != implLicense {
		c.fail("header: implementation %q version %q license %q, want %q %q %q", f.Implementation, f.Version, f.License, implModule, implVersion, implLicense)
	}
	c.guard("fixture values", func() { c.checkFixture(&f) })

	counts := fmt.Sprintf("%d vendored upstream files match their pinned SHA-256; published log: %d signed checkpoints verified, %d published tiles and %d entry bundles reproduced; "+
		"%d hash checks, %d trees (%d by leaf_data_rule; %d leaves), each root by Tessera's integration equal to ProofBuilder.SubtreeRoot's, FetchRangeNodes' and RFC 9162's MTH (%d compared), each tile equal to the tlog-tiles definition's (%d compared); "+
		"%d inclusion cases (%d valid, %d invalid), %d consistency cases (%d valid, %d invalid); %d published, %d generated; %d asserted by an upstream test; "+
		"valid is proof.VerifyInclusion/VerifyConsistency's verdict on all; the RFC 9162 answer (rfc9162_valid where given, %d cases) matched by a section 2.1.3.2/2.1.4.2 transcription %d/%d; "+
		"ProofBuilder rebuilt %d accepted paths, all equal to RFC 9162 PATH/PROOF (%d), %d subtree lists equal proof.Inclusion/Consistency node IDs, %d proofs fetched exactly the tiles holding those nodes; "+
		"the same %d proofs over the tiles of the grown 70000-leaf log, whose partial tiles are gone (%d partial-tile requests answered by a full tile), and %d consistency proofs between older sizes from that log's own ProofBuilder; %d bytes",
		c.vendored, c.checkpoints, c.publishedTiles, c.bundles,
		c.hashChecks, c.trees, c.ruleTrees, c.treeLeaves, c.rootsCompared, c.tilesCompared,
		c.inclusion, c.inclusionValid, c.inclusion-c.inclusionValid, c.consistency, c.consistencyValid, c.consistency-c.consistencyValid,
		c.published, c.generated, c.upstreamAsserted,
		c.overrides, c.rfcAgreed, c.inclusion+c.consistency,
		c.pathsRebuilt, c.refPathsAgree, c.subtreeLists, c.tileSetsChecked,
		c.fallbackProofs, c.fallbackFetches, c.olderSizeProofs, len(raw))
	return counts, c.errs
}

// maxFixtureBytes is the size budget of the fixture file (3 MB).
const maxFixtureBytes = 3_000_000
