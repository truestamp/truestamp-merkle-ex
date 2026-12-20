<!--
Copyright (c) 2025-2026 Truestamp, Inc.
SPDX-License-Identifier: Apache-2.0
-->

# Known answers from other implementations

Each file here holds the Merkle known answers of a Go implementation of RFC 9162 section
2.1 (the trees and proofs of RFC 6962): the roots, hashes and proofs its tests publish,
the corrupted proofs they reject, and cases computed with the implementation's own
functions from its tests' data (named `generated:`). `tessera.json` holds proofs from
Tessera's client proof builder reading tiles the program lays out per C2SP tlog-tiles.
`production-logs.json` holds other published data instead: inclusion proofs from Rekor's
production log, the tessera and serverless-log test log, and ics23's test vectors.

`test/truestamp/merkle/interop_test.exs` checks the library against every tree root,
every node hash, every inclusion and consistency verdict, every subtree list, and, for
every accepted proof whose tree is in the file, the proof the library itself generates.
It builds trees from their leaf data where a file gives it and from their leaf hashes
otherwise, and verifies from leaf hashes, all through the public API.

| File | Implementation | Version | License | Trees | Inclusion cases | Consistency cases | Largest tree size |
|---|---|---|---|---:|---:|---:|---:|
| `transparency-dev-merkle.json` | github.com/transparency-dev/merkle (with Trillian and C++ CT lineage) | v0.0.3-0.20261202192759-29b90f24a06d | Apache-2.0 | 69 | 817 | 1,434 | 3,630,887 |
| `tessera.json` | github.com/transparency-dev/tessera's client.ProofBuilder over tlog-tiles | v1.0.3-0.20261216093414-6233b32447b0 | Apache-2.0 | 46 | 1,266 | 1,255 | 70,001 |
| `x-mod-sumdb-tlog.json` | golang.org/x/mod/sumdb/tlog | v0.41.0 | BSD-3-Clause | 26 | 1,215 | 902 | 100 |
| `sigsum-go.json` | sigsum.org/sigsum-go | v0.14.1 | BSD-2-Clause | 108 | 812 | 919 | 100 |
| `cometbft-crypto-merkle.json` | github.com/cometbft/cometbft/crypto/merkle | v1.0.1 | Apache-2.0 | 46 | 1,430 | none | 100 |
| `certificate-transparency-go.json` | github.com/google/certificate-transparency-go/merkletree | v1.0.16 | Apache-2.0 | 9 | 130 | none | 16 |
| `codenotary-merkletree.json` | github.com/codenotary/merkletree | v0.1.2 | Apache-2.0 | 68 | 1,549 | none | 65 |
| `production-logs.json` | Rekor proofs (via sigstore-go, sigstore-conformance, rekor, rekor-tiles), the tessera and serverless-log test log, ics23 test vectors | per source, in the file | Apache-2.0 | 18 | 420 | none | 1,340,288,195 |

That is 390 trees, 7,639 inclusion cases and 4,510 consistency cases. transparency-dev/merkle
and Tessera are at the versions tesserad uses. The largest tree size is the largest in a
tree or a proof; the largest tree built from its leaves has 70,000 leaves (Tessera's, read
through tiles that include partial ones at three levels). certificate-transparency-go and
codenotary/merkletree have consistency verifiers, and their programs use them on this
library's own vectors, but their files hold no consistency cases yet.

Every implementation agrees with RFC 9162 on every tree root. Where a verdict departs from
the RFC, the file keeps the implementation's verdict as `valid` and adds
`rfc9162_valid`, and the library is held to the RFC:

- codenotary/merkletree accepts an inclusion path cut short at the right edge, or one with
  extra nodes, when the chain it computes happens to equal the root it is given (785
  cases).
- transparency-dev/merkle, and Tessera through it, accept a consistency proof between equal
  sizes with an empty path and any two equal roots, even roots that are not 32 bytes or
  are empty (`proof/verify.go:156-160`; 3 and 2 cases). A Tessera client never reaches it,
  since it verifies only when a log has grown.
- sigsum-go accepts a consistency proof from size 0 with an empty path when the old root is
  the empty tree's, whatever the new root, and never checks that the old size is at most
  the new one (`pkg/merkle/verify.go`; 19 cases): it accepts 1 to 0 with 64 nodes, since
  `newSize - 1` wraps, and panics ("internal error: left over path elements",
  `verify.go:86`) on 7 to 6 with 4 nodes. Its own callers check the sizes first.

Two verifiers depart from the RFC where no file shows it: certificate-transparency-go, whose
file holds inclusion cases only, and transparency-dev/merkle v0.0.2, which production-logs
uses for inclusion alone. Their programs' `-ours` checks pin the refusals they accept:

- certificate-transparency-go accepts a consistency proof from size 0 with an empty path
  and any two roots, and one between equal sizes with an empty path and any two equal
  roots, even empty ones. It checks no hash's length: a 31-byte leaf hash and a 33-byte
  node can verify.
- transparency-dev/merkle refuses a consistency proof from size 0 only since its unreleased
  HEAD, the pseudo-version pinned here and by tesserad. v0.0.2, its latest tag and the
  version Tessera v1.0.4 requires, accepts an empty proof from size 0 against any two
  roots, and checks no node's length.

ics23 carries no index or size and accepts a path of any length; the production-logs file
records that as a deviation and takes its verdicts from transparency-dev/merkle.
golang.org/x/mod's tlog loops forever in its split helper for a tree size above 2^62; its
program guards every call that takes a size from a file.

## The format

Hashes are lowercase hex. Each file has:

- `implementation`, `version`, `license`, `sources` (upstream file and line ranges), `notes`,
  `deviations` and `discrepancies`.
- `empty_root`: the root of the empty tree, or `null` if the implementation publishes none.
- `hash_checks`: `{name, kind, input_hex | left + right, hash}`, a leaf hash
  (`SHA-256(0x00 || input)`) or a node hash (`SHA-256(0x01 || left || right)`).
- `trees`: `{name, leaf_data, leaf_hashes, leaf_data_rule, tree_size, root}`. The leaves are
  listed as `leaf_hashes`, or described by `leaf_data_rule`: leaf `i`, for `i` from `first` to
  `first + tree_size - 1`, is the encoding of `i`: `u16le` (2 bytes little-endian), `u64be`
  (8 bytes big-endian) or `decimal_ascii`.
- `inclusion`: `{name, leaf_hash, leaf_index, tree_size, path, root, valid, rfc9162_valid?,
  upstream_expectation, subtrees?}`. `valid` is the implementation's own verdict.
  `rfc9162_valid`, given where the implementation or its upstream test disagreed with RFC
  9162 or with each other, is RFC 9162's verdict, and the library is held to it. Refused
  cases include values no verifier should accept: negative indexes, a tree size of 0, and
  hashes that are not 32 bytes.
- `consistency` (in the files of implementations that have consistency proofs):
  `{name, tree_size_1, tree_size_2, root_1, root_2, path, valid, rfc9162_valid?,
  upstream_expectation, subtrees?}`, the same way. RFC 9162's verdict needs
  `0 < tree_size_1 <= tree_size_2`, 32-byte roots and nodes, and, for equal sizes, an empty
  path and equal roots.
- `subtrees`, where the implementation exposes them: the perfect subtrees `[level, index]`
  the proof is built from, in the implementation's order (transparency-dev/merkle's
  `Nodes.IDs`). The library's `inclusion_subtrees/2` and `consistency_subtrees/2` must
  return the same list.

Some integers reach 2^64 - 1. A JavaScript reader needs a JSON parser that keeps 64-bit
integers exact.

## How the files are made and checked

`interop/go/<name>/` holds the Go program behind `<name>.json`. It carries the upstream
literals it copies, each marked with its module, version, file and lines, and the upstream
licenses; its `NOTICE` lists them. From that directory:

    go run . -fixtures ../../../vectors/interop/<name>.json -write   rebuild the file
    go run . -fixtures ../../../vectors/interop/<name>.json          check it
    go run . -fixtures ../../../vectors/interop/<name>.json -ours ../../../vectors/merkle.json

A check confirms every value with the implementation's own functions and fails unless the
file is exactly what `-write` produces. `-ours` also checks this library's
`vectors/merkle.json` with that implementation, through the checker the programs share in
`interop/go/ours`: every root of every prefix, every proof the implementation can generate
and verify, the accepted proofs at sizes up to 2^64 - 1 (64-node inclusion and 65-node
consistency paths), and the refusals any RFC 9162 verifier must make, each tried against
the roots a verifier that skipped the check would reach. Where a program lists its
implementation's error texts for a refusal, the implementation's error must contain one; a
refusal marked `"order": true` fails more than one check, so any text listed for that kind
of proof will do. A program pins, by name, the cases its implementation's API cannot be
given (a hash its types cannot hold, a size it has no way to express) and the refusals it
accepts (codenotary's among them), and pins how many cases are past the largest tree size
its API takes, so a change in any of them is caught. No Go program can ask a refusal whose
JSON values no `[]byte` or `uint64` holds (a number or null where a hash or size belongs);
each program counts those on its OK line.

`mix test --include go_interop` (`task test-go`) runs all eight programs that way, and CI
does so, on one leg, for every push to `main` and every pull request. Plain `mix test`
needs no Go: it reads the committed files.
