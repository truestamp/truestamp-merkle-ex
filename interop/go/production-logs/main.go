// Copyright (c) 2025-2026 Truestamp, Inc.
// SPDX-License-Identifier: Apache-2.0

// Command production-logs checks the production-logs interop fixture: Rekor
// proofs from sigstore-go v1.3.0, rekor v1.5.4, rekor-tiles v0.1.11 and the
// sigstore-conformance suite, the transparency-dev golden log from tessera
// v1.0.4 and serverless-log, and the ics23 v0.11.0 Tendermint vectors, all held
// to transparency-dev/merkle v0.0.2 and an RFC 9162 reference.
//
// In the truestamp-merkle-ex repository the program is
// interop/go/production-logs/ and its fixture is
// vectors/interop/production-logs.json. With -ours it also checks the
// library's own vectors with transparency-dev/merkle v0.0.2 (ours.go). Its
// command line and result lines are ours.Main's, with the ID
// production-logs@<version>, the fixture's version with its spaces replaced by
// "+". Upstream data is vendored under testdata/ (see NOTICE) and compiled in,
// so nothing outside this module directory is read except the -fixtures and
// -ours paths.
package main

import (
	"fmt"
	"strings"

	"github.com/truestamp/truestamp-merkle-ex/interop/go/ours"
)

func main() {
	id := "production-logs@" + strings.ReplaceAll(version, " ", "+")
	ours.Main(ours.Program{Name: "production-logs", ID: id, Fixtures: checkFixtures, Ours: checkOurs})
}

// checkFixtures regenerates the file from the vendored upstream data, writing it to
// path first with write, then re-derives every value in the file at path.
func checkFixtures(path string, write bool) (string, []string) {
	var wrong []string
	for _, m := range linked {
		if err := ours.Linked(m.path, m.version); err != nil {
			wrong = append(wrong, err.Error())
		}
	}
	if len(wrong) > 0 {
		return "", wrong
	}
	regenerated, b := buildBytes()
	if regenerated == nil {
		for i, e := range b.errs {
			b.errs[i] = "upstream: " + e
		}
		return "", b.errs
	}
	var f Fixture
	raw, problems := ours.ReadFixture(path, regenerated, write, 1_500_000, &f)
	if raw == nil {
		return "", problems
	}
	c := &checker{}
	c.checkFixture(&f)
	return fmt.Sprintf("%d hash checks, %d trees (%d leaves, %d leaf proofs), %d inclusion (%d valid, %d invalid; %d published, %d generated; upstream asserts %d valid, %d invalid), %d rfc9162 overrides, %d discrepancies, %d upstream literal checks",
		c.hashChecks, c.trees, c.treeLeaves, c.treeProofs, c.inclusion, c.valid, c.invalid,
		c.published, c.generated, c.upstreamValid, c.upstreamInvalid, c.overrides, len(f.Discrepancies), b.literalChecks), append(problems, c.errs...)
}
