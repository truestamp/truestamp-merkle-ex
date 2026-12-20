<!--
Copyright (c) 2025-2026 Truestamp, Inc.
SPDX-License-Identifier: Apache-2.0
-->

# production-logs interop check

This Go program lives at `interop/go/production-logs/` and checks
`vectors/interop/production-logs.json`: Merkle inclusion proofs and roots
published by production transparency logs and their test suites (sigstore-go,
rekor, rekor-tiles, sigstore-conformance, tessera, serverless-log and ics23).
It re-derives every value with transparency-dev/merkle v0.0.2 and an RFC 9162
reference written from the RFC, and requires the file to equal the bytes it
regenerates from the vendored upstream data.

Run it from this directory. `-fixtures` is required.

```sh
go run . -fixtures ../../../vectors/interop/production-logs.json          # check
go run . -fixtures ../../../vectors/interop/production-logs.json -write   # regenerate, then check
go run . -fixtures ../../../vectors/interop/production-logs.json -ours ../../../vectors/merkle.json   # also check the library's own vectors
```

On success it prints one `OK fixtures production-logs@<version>: ...` line
and, with `-ours`, one `OK ours production-logs@<version>: ...` line, where
`<version>` is the fixture's version string with its spaces replaced by `+`.
Each problem is one line starting `FAIL fixtures ` or `FAIL ours `, and a bad
flag, a missing or empty path or a positional argument is one
`FAIL usage: ...` line; any of these exits 1. `-h` prints usage to stderr and
exits 0.

`-ours` checks the library's own known answers, `vectors/merkle.json`, with
transparency-dev/merkle v0.0.2, the verifier this program holds the fixture to,
through the shared checker in `interop/go/ours` (`ours.go` is the adapter).
Every root of every prefix of every tree must equal `compact.Range`'s and
`testonly.Tree`'s; every inclusion and consistency proof must equal the one
`testonly.Tree` gives and the one built from `proof.Inclusion` and
`proof.Consistency`'s node IDs by `Nodes.Rehash`, whose node IDs must be the
file's subtrees, and must verify; and every refusal an RFC 9162 verifier must
make must be refused, with transparency-dev/merkle's matching error, against
every root the checker offers. The refusals whose leaf, old root or node is a
number or null are not asked, and are counted. The refusals v0.0.2 accepts are
pinned: a node of the wrong length (v0.0.2 checks only the leaf hash's length),
a consistency proof from size 0 with no nodes, and equal sizes with an old root
of 31 bytes. Each is named in `ours.go` with its reason, and any other outcome
fails.

The upstream files it reads are vendored under `testdata/` and compiled in, so
it reads nothing outside this directory except the two paths it is given. It
builds against the shared checker in `../ours` (a `replace` in `go.mod`), and
needs no network once the Go module cache is warm. `NOTICE` lists each upstream
source, its version and license, the files here that hold its material, and
every vendored file; the license texts are in the `LICENSE-*` files.
