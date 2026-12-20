<!--
Copyright (c) 2025-2026 Truestamp, Inc.
SPDX-License-Identifier: Apache-2.0
-->

# sigsum-go interop check

This program checks truestamp_merkle against
[sigsum.org/sigsum-go](https://git.glasklar.is/sigsum/core/sigsum-go) v0.14.1.
sigsum-go implements RFC 9162 Merkle trees, and every check here uses its own
functions.

## Layout

In the truestamp_merkle repository the program is `interop/go/sigsum-go/`
(Go module `github.com/truestamp/truestamp-merkle-ex/interop/go/sigsum-go`),
its fixture file is `vectors/interop/sigsum-go.json`, and the library's own
known answers are `vectors/merkle.json`. The library's test suite runs, from
this directory:

    go run . -fixtures /abs/path/vectors/interop/sigsum-go.json -ours /abs/path/vectors/merkle.json

and requires exit status 0. To regenerate the fixture file, from this
directory:

    go run . -fixtures ../../../vectors/interop/sigsum-go.json -write

## Flags

- `-fixtures <path>` (required) is the sigsum-go fixture file: its published
  known answers and generated cases, inclusion and consistency. The program
  checks every entry with sigsum-go (`merkle.Tree`, `merkle.VerifyInclusion`,
  `merkle.VerifyConsistency`), re-runs the upstream assertions
  (`TestInclusionValid` and `TestConsistencyValid` in full), and confirms
  each verdict against the independent RFC 9162 reference in `interop/go/ours`
  (through `reference.go`).
  Where sigsum's verdict is not RFC 9162's (consistency from size 0, or from
  a larger tree to a smaller one), the case carries `rfc9162_valid` and the
  file's `deviations` say why. The file must be byte-identical to what
  `-write` regenerates, and at most 1.5 MB.
- `-write` regenerates the fixture file from the upstream literals and
  sigsum-go, then checks it. Running it twice gives the same bytes.
- `-ours <path>` also checks the library's own known answers,
  `vectors/merkle.json`, with sigsum-go, through the shared checker in
  `interop/go/ours` (`ours.go` is the adapter). Roots and proofs come from
  `merkle.Tree` (`GetRootHash`, `ProveInclusion`, `ProveConsistency`) and
  are verified with `merkle.VerifyInclusion` and `merkle.VerifyConsistency`.
  sigsum has no node IDs, so the file's subtree lists are not asked of it.
  `merkle.Tree` refuses a repeated leaf hash, so for the file's `repeated`
  tree the root and proofs are built with sigsum's hash functions in RFC
  9162's recursions, the root confirmed with `merkle.VerifyInclusionTail`;
  the OK line counts them. A hash reaches the verifiers through
  `crypto.HashFromHex`, which refuses any length but 32 bytes, and a panic
  in a verifier counts as its refusal.

  The adapter pins what comes out. Accepted refusals: the two from size 0,
  "from size 0, empty, from the empty root" and "from size 0 to size 0",
  which `merkle.VerifyConsistency` accepts (`pkg/merkle/verify.go:23-44`),
  and "tree_size_1 above tree_size_2, with an empty path, one root for both"
  (it never checks that the old size is the smaller). Every other refusal
  must be refused, against every candidate root, for one of the reasons
  `ours.go` quotes from sigsum's error messages. Not asked, and counted: the
  10 refusals whose leaf, old root or node is null or a number, which
  `[]byte` and `[][]byte` cannot hold.
- `-h` or `-help` prints the usage to stderr and exits 0.

## Output

On success the program prints one line per phase:

    OK fixtures sigsum.org/sigsum-go@v0.14.1: <counts>
    OK ours sigsum.org/sigsum-go@v0.14.1: <counts>

Each problem is one line starting `FAIL fixtures ` or `FAIL ours ` (after 50
of them, one more line counts the rest), and the program exits 1. A command
line error (an unknown flag, a missing or empty value, a stray argument, no
`-fixtures`) is one line, `FAIL usage: <reason>`, and exit status 1. A panic
in either phase becomes one FAIL line. The program reads only the two files
it is given, and writes only the `-fixtures` file with `-write`. Once the Go
module cache holds sigsum-go v0.14.1, it needs no network
(`GOFLAGS=-mod=mod GOPROXY=off`).

## Files

- `main.go` builds the fixture.
- `check.go` checks the fixture file.
- `ours.go` implements `-ours`, an adapter over `interop/go/ours`.
- `reference.go` puts the RFC 9162 reference in `interop/go/ours` (`MTH`,
  `PATH`, `PROOF` and the verifiers of sections 2.1.3.2 and 2.1.4.2, written
  with `crypto/sha256` only) to sigsum's types, and runs the same recursions
  over sigsum's own hash functions for the trees `merkle.Tree` cannot hold.
- `text.go` holds the fixture's prose.
- `upstream.go` holds the copied upstream lines, each block marked verbatim
  with its source file and line range.

The upstream material is BSD-2-Clause. `LICENSE-sigsum-go` and `NOTICE` cover
it.
