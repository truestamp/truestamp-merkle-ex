<!--
Copyright (c) 2025-2026 Truestamp, Inc.
SPDX-License-Identifier: Apache-2.0
-->

# Tessera interop check

This program checks truestamp_merkle against the proofs of
[github.com/transparency-dev/tessera](https://github.com/transparency-dev/tessera)
v1.0.3-0.20261216093414-6233b32447b0, the version tesserad uses. A Tessera log
serves C2SP [tlog-tiles](https://c2sp.org/tlog-tiles) hash tiles, and its
clients build inclusion and consistency proofs from them with
`client.ProofBuilder`, then verify them with
[github.com/transparency-dev/merkle](https://github.com/transparency-dev/merkle)
v0.0.3-0.20261202192759-29b90f24a06d (`proof.VerifyInclusion`,
`proof.VerifyConsistency`), the version Tessera's go.mod pins. This program
does both, and the library must agree with every proof and every verdict.

## Layout

In the truestamp_merkle repository the program is `interop/go/tessera/` (Go
module `github.com/truestamp/truestamp-merkle-ex/interop/go/tessera`), its
fixture file is `vectors/interop/tessera.json`, and the library's own known
answers are `vectors/merkle.json`. From this directory:

    go run . -fixtures ../../../vectors/interop/tessera.json -write   rebuild the file
    go run . -fixtures ../../../vectors/interop/tessera.json          check it
    go run . -fixtures ../../../vectors/interop/tessera.json -ours ../../../vectors/merkle.json

The library's test suite (`mix test --include go_interop`) runs the last one
and requires exit status 0.

## What it checks

**Tessera's published test log.** `testdata/` is the module's `testdata/`
(less the POSIX driver's private `.state/`), vendored byte for byte and
embedded; `upstream.go` pins each file's SHA-256. `build_log.sh` made it with
Tessera's own POSIX storage, appending 15 entries one at a time and keeping
every checkpoint. The program opens the 16 checkpoints with
`formats/log.ParseCheckpoint` and the log's key, as Tessera's client tests do,
and reproduces every published hash tile, entry bundle and checkpoint root
from the entries. Over the published tiles, `ProofBuilder` builds every
inclusion proof in every checkpoint and every consistency proof between two
of them. The four consistency proofs of `TestCheckLogStateTracker`
"Consistent" are built by replaying that test: a `LogStateTracker` moving
through checkpoints 0, 2, 3, 5, 6 and 10. They carry `upstream_expectation`
`valid`.

**Generated logs.** Leaf `i` is the 8-byte big-endian `i` (`leaf_data_rule`
`u64be`), so every log is a prefix of the largest. The sizes are 1 to 20, with
every proof, then 255, 256, 257, 511, 512, 513, 65535, 65536, 65537 and 70000.
Those put partial tiles at levels 0, 1 and 2 (`tile/2/000.p/1` from 65536
leaves on), full tiles at levels 0 and 1, and the boundaries between them
under the proofs. In the large trees the proved leaf indexes and first sizes
are the ends, the tile boundaries and their neighbours, and the middle. Each
tree's name lists its tiles. Each accepted proof's name lists the tiles
`ProofBuilder` fetched.

**How the tiles are made.** Tessera's own code is used wherever the module
exports it. That covers the tile paths (`layout.TilePath`), the partial
widths (`layout.PartialTileSize`), node addressing
(`layout.NodeCoordsToTileAddress`), the tile encoding (`api.HashTile`), and
the leaf hash and entry bundle encoding (`tessera.NewEntry`). Two pieces had
to be built here instead:

- *Integration* (`tiles.go`). Tessera's storage turns leaf hashes into tiles
  and a checkpoint root in `storage/internal/integrate.go`, an internal
  package. `integrate` transcribes it with the file's line numbers: a
  `compact.Range` over the leaf hashes, whose visitor puts each node on the
  bottom row of its tile, then the root from `GetRootHash`, or RFC 6962's
  empty root for no leaves. The program checks this against the published
  log: every published tile and checkpoint root.
- *The tile server* (`tiles.go`). `TileFetcherFunc` is Tessera's type, but a
  log serves the tiles, so the server is written here to the contract in
  `client/client.go:73-81`. It serves the tile at its path. Asked for a
  partial tile it does not have, it serves the full tile if there is one, and
  otherwise returns `os.ErrNotExist`.

Two checks rest on the tlog-tiles spec alone. First, every tile is compared
with the spec's definition (`c2spTiles`). That definition takes its hashes
from the RFC 9162 reference and its paths from the spec's own index
encoding. Second, every accepted proof of a generated log is rebuilt over the
tiles of the 70000-leaf log once its partial tiles are gone, as Tessera's
POSIX garbage collection leaves them. `ProofBuilder` then has to take a full
tile where it asks for a partial one and cut it down. The 70000-leaf log's
own `ProofBuilder` also rebuilds every consistency proof between older
sizes.

**Roots.** A root is the one Tessera writes into a checkpoint: the
integration's. It must equal `ProofBuilder.SubtreeRoot(0, size)` and the root
of `client.FetchRangeNodes` over the tiles (what a client computes), and the
RFC 9162 MTH. The first size's root of each accepted consistency proof must
equal `SubtreeRoot` over the larger tree's tiles.

**Proofs and subtrees.** `ProofBuilder.InclusionProof` and `ConsistencyProof`
take the node IDs of merkle's `proof.Inclusion` and `proof.Consistency`. They
fetch each node's tile and fold the right edge with `proof.Nodes.Rehash`. The
file's `subtrees` are those node IDs. For every accepted proof the program
checks three things: `ProofBuilder` fetched exactly the tiles that hold
those nodes, at the partial widths `layout.PartialTileSize` gives; the path
equals RFC 9162's PATH or PROOF (the reference in `interop/go/ours`); and
merkle verifies it.

**Refused cases.** Each accepted proof is corrupted once, or twice in the
small trees and the published log, rotating through the corruptions:

- a node changed, dropped (first or last), added or swapped;
- another index, size, leaf or root;
- an index equal to the size;
- for consistency, from size 0, a first size above the second, and equal
  sizes with a non-empty path.

The published log adds consistency from size 0 to each checkpoint, which
`ProofBuilder.ConsistencyProof(0, n)` refuses to build. Ten cases have a hash
that is not 32 bytes. Every verdict is merkle's, and the RFC 9162 reference
must agree. Some corruptions with a changed tree size still verify: the path
folds the same way at both sizes, and only the root binds a size. Those are
`valid`, say so in their names, and RFC 9162 agrees.

**One deviation.** For equal sizes with the empty proof, merkle's
`RootFromConsistencyProof` (`proof/verify.go:156-160`) returns `root1`
without checking that it is 32 bytes. So `VerifyConsistency` accepts any two
equal byte strings as the roots, the empty string included. The two such
cases carry `rfc9162_valid: false`, and the file's `deviations` explain it. A
Tessera client never asks this: `LogStateTracker.Update` returns before
verifying when the new checkpoint is not larger.

## Flags

- `-fixtures <path>` (required) is the fixture file. The program checks every
  value in it as above. The file must be byte-identical to what `-write`
  produces, and at most 3 MB.
- `-write` regenerates the fixture file, then checks it. Running it twice
  gives the same bytes.
- `-ours <path>` also checks the library's own known answers,
  `vectors/merkle.json`, through the shared checker in `interop/go/ours`
  (`ours.go` is the adapter). Leaf hashes are `tessera.NewEntry`'s. A root is
  the integration's checkpoint root, which must equal
  `ProofBuilder.SubtreeRoot` over the tiles. Proofs come from `ProofBuilder`
  over those tiles, and must fetch exactly the tiles holding the node IDs.
  The subtrees are `proof.Inclusion` and `proof.Consistency` node IDs.
  Verification is merkle's. Not asked, and counted: the 10 refusals whose
  leaf, old root or node is null or a number, which `[]byte` and `[][]byte`
  cannot hold. One refusal is accepted, and pinned: equal sizes with an old
  root of 31 bytes, which merkle returns unchecked (a Tessera client never
  asks). Every other refusal must be refused, against every candidate root,
  for a reason `ours.go` quotes from merkle's error messages.
- `-h` or `-help` prints the usage to stderr and exits 0.

## Output

On success the program prints one line per phase and exits 0:

    OK fixtures github.com/transparency-dev/tessera@v1.0.3-0.20261216093414-6233b32447b0: <counts>
    OK ours github.com/transparency-dev/tessera@v1.0.3-0.20261216093414-6233b32447b0: <counts>

Each problem is one line starting `FAIL fixtures ` or `FAIL ours `, and the
program exits 1. A command line error (an unknown flag, a missing or empty
value, a stray argument, no `-fixtures`) is one line, `FAIL usage: <reason>`,
and exit status 1. A panic becomes a FAIL line. The program first confirms
that the Tessera and merkle versions linked into it are the pinned ones.
Apart from the two files it is given, it reads nothing at run time: the
published log is embedded. Once the Go module cache is warm it needs no
network (`GOFLAGS=-mod=mod GOPROXY=off`).

## Files

- `main.go` checks the linked versions and the fixture file's counts.
- `build.go` builds the fixture: the published log's cases, the generated
  logs' cases, and their corruptions.
- `check.go` checks the fixture file.
- `published.go` reads and reproduces the published log.
- `tiles.go` holds Tessera's integration (transcribed), the tile server, the
  grown log's tile set, and the tlog-tiles definition the tiles are checked
  against.
- `ours.go` implements `-ours`, an adapter over `interop/go/ours`.
- `text.go` holds the fixture's sources and notes.
- `upstream.go` holds the upstream literals and the vendored files' SHA-256.
- `testdata/` is Tessera's published test log, vendored.

The upstream material is Apache-2.0. `LICENSE-tessera`,
`LICENSE-transparency-dev-merkle` and `NOTICE` cover it.
