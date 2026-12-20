<!--
Copyright (c) 2025-2026 Truestamp, Inc.
SPDX-License-Identifier: Apache-2.0
-->

# certificate-transparency-go interop check

This Go program checks Merkle known answers against
`github.com/google/certificate-transparency-go` v1.0.16. That is the last
release with its own RFC 6962 Merkle code, in package `merkletree`. The
program lives at `interop/go/certificate-transparency-go/` in the
truestamp_merkle library, and its fixture at
`vectors/interop/certificate-transparency-go.json`.

It does two things:

1. It checks the fixture of that module's published known answers. It
   regenerates the fixture from upstream test code (held byte for byte in
   `upstream_vectors.go`) and from the module's own hasher and verifier. The
   file must equal that output byte for byte, and every value is checked again.
2. With `-ours`, it checks truestamp_merkle's own known answers
   (`vectors/merkle.json`) with the module's `TreeHasher` and
   `MerkleVerifier`, through the shared checker in `interop/go/ours`. The
   module has no tree builder and no prover, so roots come from RFC 9162's
   MTH recursion over the module's hasher, and no proof is generated: every
   inclusion and consistency proof in the file must pass the module's
   verifier, and every refusal an RFC 9162 verifier must make must be
   refused against every root the checker offers.

## Running it

From this directory:

    go run . -fixtures ../../../vectors/interop/certificate-transparency-go.json
    go run . -fixtures ../../../vectors/interop/certificate-transparency-go.json -write
    go run . -fixtures ../../../vectors/interop/certificate-transparency-go.json -ours ../../../vectors/merkle.json

The first checks the fixture, the second regenerates it and then checks it,
and the third also checks the library's own vectors. The library's opt-in
`go_interop` tests run the third form with absolute paths and require exit
status 0.

`-fixtures` is required. On success the program prints
`OK fixtures github.com/google/certificate-transparency-go@v1.0.16: <counts>`
and, with `-ours`, `OK ours github.com/google/certificate-transparency-go@v1.0.16: <counts>`,
then exits 0. Each problem prints one line starting `FAIL fixtures ` or
`FAIL ours `, and the program exits 1. A bad command line (an unknown flag, a
missing or empty value, a stray argument) prints the single line
`FAIL usage: <reason>` and exits 1. `-h` prints the usage to stderr and exits 0.

## How strict `-ours` is

The checker reads `vectors/merkle.json` strictly: a member it does not know,
a hash that is not 32 bytes or an empty section fails the run. The refusals
the module accepts are pinned by name in `ours.go`, each with its reason; a
case that comes out any other way is a FAIL. Accepted: the inclusion refusals
with a leaf hash or a node of the wrong length (the module checks no length),
a consistency proof from size 0 with no nodes (the module takes any tree as
consistent with the empty one), and equal sizes with an old root of 31 bytes.
Not asked: the 15 cases with a size past 2^63 - 1 (the module's sizes and
indices are `int64`), a number `ours.go` pins, and the refusals whose leaf,
old root or node is a number or null. The OK line counts both. A refusal must
also give one of the module's error texts that `ours.go` lists for it. An
inclusion proof whose leaf data the file gives is verified both by hash and
from the data, and the two must agree.

The program reads nothing outside this directory apart from the two paths it
is given. It needs Go 1.26, the modules in `go.sum` and the shared checker
in `../ours` (a `replace` in `go.mod`). Once the modules are in the module
cache it needs no network (`GOFLAGS=-mod=mod GOPROXY=off` works).

## Files

- `main.go`: the fixture check. The command line is `ours.Main`'s.
- `ours.go`: the `-ours` check, an adapter over `interop/go/ours`.
- `upstream_vectors.go`: upstream test code, copied byte for byte.
- `testdata/certificate-transparency-go@v1.0.16/`: upstream files vendored
  byte for byte. Their SHA-256 values are pinned in `main.go`.
- `LICENSE-certificate-transparency-go`, `NOTICE`: upstream license and
  attribution.
