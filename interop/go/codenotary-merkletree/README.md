<!--
Copyright (c) 2025-2026 Truestamp, Inc.
SPDX-License-Identifier: Apache-2.0
-->

# codenotary-merkletree interop check

Checks truestamp_merkle against
[github.com/codenotary/merkletree](https://github.com/codenotary/merkletree)
v0.1.2 (Apache-2.0, vChain, Inc.), an RFC 6962 / RFC 9162 section 2.1 Merkle
tree in Go.

This program lives at `interop/go/codenotary-merkletree/` in the
truestamp_merkle repository, and its fixture at
`vectors/interop/codenotary-merkletree.json`. `mix test --include go_interop`
runs, from this directory:

    go run . -fixtures <abs>/vectors/interop/codenotary-merkletree.json -ours <abs>/vectors/merkle.json

and requires exit status 0. To regenerate the fixture, run from this
directory:

    go run . -fixtures ../../../vectors/interop/codenotary-merkletree.json -write

- **Fixture check** (`-fixtures <path>`, required; one line,
  `OK fixtures github.com/codenotary/merkletree@v0.1.2: ...`). Rebuilds the
  fixture from the vendored upstream literals and from verbatim upstream
  tests run against the module, requires the file to be byte-identical, and
  re-derives every value in it with the module's functions. `-write`
  regenerates the file first.
- **`-ours <path>`** (one line, `OK ours github.com/codenotary/merkletree@v0.1.2: ...`).
  Checks the library's own known answers, `vectors/merkle.json`, with the
  module's functions, through the shared checker in `interop/go/ours`
  (`ours.go` is the adapter). Every root of every prefix of every tree must
  equal `MTH` and `Root` of a store built with `Append`; every inclusion
  proof must equal `InclusionProof` on a store and `MPath`, and pass
  `Path.VerifyInclusion` with `at = tree_size - 1`; every consistency proof
  must equal `ConsistencyProof` on a store and `MProof`, and pass
  `Path.VerifyConsistency`; and every refusal an RFC 9162 verifier must make
  must be refused against every root the checker offers. The module names a
  tree by `at = tree_size - 1` and holds hashes as `[32]byte`, so it cannot
  be asked about a size of 0 or a hash of another length, and the checker
  skips those cases. They and the refusals the module accepts are pinned,
  each named in `ours.go` with its reason, and any other outcome fails. The
  refusals whose leaf, old root or node is a number or null are not asked,
  and are counted.

Each problem prints one line: `FAIL usage: ...` for a bad command line (an
unknown flag, a missing or empty value, a repeated flag, a stray argument,
no `-fixtures`), otherwise `FAIL fixtures ...` or `FAIL ours ...`. Any FAIL
means exit status 1, and a panic in either check becomes a FAIL line.
`-h` prints the usage to stderr and exits 0.

`Path.VerifyInclusion` does not check path length: it succeeds when the
index and the last-leaf position meet after the last node and the hash
equals the root, so it accepts a valid path with nodes appended and some
right-edge prefixes. The fixture records these cases as `rfc9162_valid`
overrides. Under `-ours` the module accepts exactly three inclusion refusals
("one node extra", "65 nodes for index 0 of 2^64 - 1 leaves" and "a node for
one leaf"), which `ours.go` pins by name.

Needs Go 1.26, github.com/codenotary/merkletree v0.1.2, which `go.sum`
pins, and the shared checker in `../ours` (a `replace` in `go.mod`). With a warm module cache it runs offline
(`GOFLAGS=-mod=mod GOPROXY=off GOTOOLCHAIN=local`). `NOTICE` lists the
upstream material here and its license (`LICENSE-codenotary-merkletree`).
