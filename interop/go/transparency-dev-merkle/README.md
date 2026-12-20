<!--
Copyright (c) 2025-2026 Truestamp, Inc.
SPDX-License-Identifier: Apache-2.0
-->

# transparency-dev/merkle interop check

A Go program that checks truestamp_merkle's interop fixture for
[github.com/transparency-dev/merkle](https://github.com/transparency-dev/merkle)
v0.0.3-0.20261202192759-29b90f24a06d (main branch, commit 29b90f24a06d,
untagged: the version tesserad and Tessera use) with that implementation's own
functions. It can also check the library's own known answers
(`vectors/merkle.json`) the same way.

The program is `interop/go/transparency-dev-merkle/` and its fixture is
`vectors/interop/transparency-dev-merkle.json`. From the program directory:

```sh
go run . -fixtures ../../../vectors/interop/transparency-dev-merkle.json
go run . -fixtures ../../../vectors/interop/transparency-dev-merkle.json -ours ../../../vectors/merkle.json
go run . -fixtures ../../../vectors/interop/transparency-dev-merkle.json -write
```

The last command regenerates the fixture from the upstream literals and then
checks it. `-fixtures` is required. `-ours` is optional, but when it is
given its path must not be empty.

On success the program prints one line per phase and exits 0:
`OK fixtures github.com/transparency-dev/merkle@v0.0.3-0.20261202192759-29b90f24a06d: ...`
and, with `-ours`, `OK ours github.com/transparency-dev/merkle@v0.0.3-...: ...`.
Each problem prints one line starting `FAIL fixtures ` or `FAIL ours `, and
the exit status is 1. A usage error (an unknown flag, a missing or empty value,
a positional argument) prints the single line `FAIL usage: <reason>` and exits
1. `-h` prints the usage to stderr and exits 0.

## The fixture check

It confirms every hash, tree root, and inclusion and consistency verdict with
the implementation (`proof.VerifyInclusion`, `proof.VerifyConsistency` and the
`RootFrom...` functions), every valid path whose tree is in the file with its
provers (`testonly.Tree`), and every `subtrees` list with `proof.Inclusion` and
`proof.Consistency`, folding those nodes' hashes with `Nodes.Rehash` into the
path, as Tessera builds proofs. It runs every case through
trillian@v1.4.2's `logverifier` as a second verifier, and through the RFC 9162
reference in `interop/go/ours`, written from the RFC alone (sections 2.1.3.2
and 2.1.4.2); `rfc9162_valid` must be present exactly where the RFC's verdict
differs. It reruns the upstream
assertions over the verbatim upstream literals, reproduces the two
subtree-vector digests of `testonly/vectors_test.go` with the implementation's
subtree API and with the RFC 9162 reading, and requires the file to be exactly
what `-write` produces.

What the file holds:

- The published inclusion cases: v0.0.2's `proof/verify_test.go` literals and
  corruptions (this version moved them into `testdata/inclusion`, which the
  program matches one for one), the `testonly`, `rfc6962`, `compact` and
  `proof/proof_test.go` tables, and the Trillian and certificate-transparency
  lineage.
- The published consistency cases: every file of this version's
  `testdata/consistency` (98), with its `wantErr` as the upstream expectation.
  The program regenerates them with v0.0.2's `TestVerifyConsistency` and
  `corruptConsistencyProof`: 95 match, two changed expectation and one was added
  with the CHANGELOG's "consistency proofs from size1 = 0 ... now always fail".
  Also the `proof_test.go` `TestConsistency` node-ID shapes, materialized over
  `genEntries`, and the lineage's consistency probes and corruptions.
- Generated cases (`generated:`): every inclusion proof of trees 1 to 16, and
  consistency proofs for every m in trees of 1 to 17, 31 to 33 and 63 to 65
  leaves, with a spread of m for 127 to 129, 255 to 257 and 1000, each with its
  `subtrees` and its tree in the file; and refusals built from them (size 0,
  swapped or equal sizes, a wrong old root, nodes changed, dropped, added or
  reordered, and nodes or roots of the wrong length).

Left out: `testdata/subtreeinclusion` and `testdata/subtreeconsistency`, and
the tests of the same API. They are proofs about a subtree `[start, end)` of
the tree (draft-ietf-plants-merkle-tree-certs), a different proof type outside
RFC 9162.

The one deviation from RFC 9162: `proof.VerifyConsistency` accepts equal
sizes with any two equal roots, even ones that are not 32 bytes
(`proof/verify.go:156-160`). The file's notes give the details.

## The `-ours` check

`ours.go` describes the implementation to the shared checker in
`interop/go/ours`, which checks `vectors/merkle.json`: every root of every
prefix of every tree, every inclusion and consistency proof (generated two
ways, `testonly.Tree`'s and Tessera's, from `proof.Inclusion` and
`proof.Consistency` node IDs and `Nodes.Rehash`), every subtree list, every
accepted proof, and the refusals an RFC 9162 verifier must make, each against
several candidate roots and with the reason the implementation gives. The
cases the implementation's API cannot express (a leaf, node or root that is a
JSON number or null) are not asked, and are counted. One refusal is accepted,
and pinned by name: equal sizes with an old root of 31 bytes
(`proof/verify.go:156-160` returns root1 unchecked).

## Running offline

Apart from the two files it is given, the program reads nothing at run time.
The upstream testdata it uses is embedded from `testdata/upstream`, copied byte
for byte from the module (see `testdata/upstream/SOURCE.txt`). Once the module
cache is warm, it needs no network
(`GOFLAGS=-mod=mod GOPROXY=off GOTOOLCHAIN=local`).

Upstream material and licenses are listed in `NOTICE`, with the license
texts in `LICENSE-*`.
