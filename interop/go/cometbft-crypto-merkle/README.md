<!--
Copyright (c) 2025-2026 Truestamp, Inc.
SPDX-License-Identifier: Apache-2.0
-->

# cometbft-crypto-merkle interop check

A Go program that confirms the published Merkle known answers of
`github.com/cometbft/cometbft/crypto/merkle` v1.0.1 (an RFC 9162 section 2.1
tree) with that implementation's own functions, and checks the library's own
vectors with the same implementation.

In the truestamp_merkle repository the program is `interop/go/cometbft-crypto-merkle/`
and its fixture is `vectors/interop/cometbft-crypto-merkle.json`. From the
program directory:

```sh
go run . -fixtures ../../../vectors/interop/cometbft-crypto-merkle.json
go run . -fixtures ../../../vectors/interop/cometbft-crypto-merkle.json -ours ../../../vectors/merkle.json
go run . -fixtures ../../../vectors/interop/cometbft-crypto-merkle.json -write
```

- `-fixtures` (required): the fixture file. The program rebuilds it from the
  upstream test literals (`upstream.go`, `upstream_extra.go`, each cited by
  file and line) and the implementation, requires the file to match byte for
  byte, and re-checks every value in it against the implementation and the
  independent RFC 9162 reference in `interop/go/ours` (through `rfc9162.go`).
  It prints one line
  `OK fixtures github.com/cometbft/cometbft/crypto/merkle@v1.0.1: <counts>`.
- `-ours` (optional, must name a file): also checks the library's own known
  answers, `vectors/merkle.json`, with the implementation, through the shared
  checker in `interop/go/ours` (`ours.go` is the adapter), and prints
  `OK ours github.com/cometbft/cometbft/crypto/merkle@v1.0.1: <counts>`. Every
  root of every prefix of every tree must equal `HashFromByteSlices` (which
  must agree with `HashFromByteSlicesIterative` and `ProofsFromByteSlices`),
  every inclusion proof must equal the one `ProofsFromByteSlices` gives and
  pass `Proof.ValidateBasic` and `Proof.Verify`, and every refusal an RFC 9162
  verifier must make must be refused, with the matching upstream error, against
  every root the checker offers. The package has no consistency proofs. The
  cases the API cannot be asked are not asked, and are counted on the OK line:
  the 6 cases with a size past 2^63 - 1 (`Proof` holds `Total` and `Index` as
  `int64`), a number `ours.go` pins, and the refusals whose leaf or node is a
  number or null. No refusal is accepted. `Proof.Verify` alone checks no hash
  length: it is `ValidateBasic`, which cometbft runs on every proof it decodes
  (`ProofFromProto`), that refuses a node of the wrong length.
- `-write`: regenerates the fixture file, then checks it.

Each problem prints one line beginning `FAIL fixtures ` or `FAIL ours `, and
the exit status is 1. A bad command line (unknown flag, missing or empty value,
stray argument) prints one line `FAIL usage: <reason>` and exits with status 1;
`-h` prints the usage to stderr and exits with status 0. The program reads only
the two paths it is given. It builds against the shared checker in `../ours`
(a `replace` in `go.mod`). The first build needs the module proxy; after that it
runs offline (`GOFLAGS=-mod=mod GOPROXY=off`).

Upstream material and its license are listed in `NOTICE` and
`LICENSE-cometbft`.
