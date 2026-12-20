// Copyright (c) 2025-2026 Truestamp, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

// The fixture's sources and notes.

import (
	"fmt"
	"strings"
)

const (
	tdTessera = "github.com/transparency-dev/tessera@" + implVersion
	tdMerkle  = "github.com/transparency-dev/merkle@" + merkleVersion
)

func sources() []string {
	return []string{
		tdTessera + " client/client.go:171-326 ProofBuilder: InclusionProof and ConsistencyProof take proof.Inclusion / proof.Consistency node IDs, fetch them through the node cache and fold them with proof.Nodes.Rehash; :436-573 nodeCache: GetNode fetches the tile holding a node at layout.NodeCoordsToTileAddress, asking for layout.PartialTileSize's width, and fetchTileNodes takes a full tile in place of a partial one and truncates it",
		tdTessera + " client/client.go:73-81 TileFetcherFunc contract (a missing partial tile falls back to the full tile; neither is os.ErrNotExist); :122-133 FetchRangeNodes; :253-274 SubtreeRoot",
		tdTessera + " client/client.go:384-421 LogStateTracker.Update: a consistency proof from ProofBuilder, verified with proof.VerifyConsistency; none from size 0 (:397)",
		tdTessera + " api/layout/tile.go:17-49 TileHeight, TileWidth, PartialTileSize, NodeCoordsToTileAddress; api/layout/paths.go:114-151 NWithSuffix, TilePath, fmtN; api/state.go:29-64 HashTile MarshalText/UnmarshalText; api/state.go:73-93 EntryBundle.UnmarshalText",
		tdTessera + " entry.go:87-105 NewEntry: LeafHash = rfc6962 HashLeaf(data), bundle entry = 2-byte big-endian length || data",
		tdTessera + " storage/internal/integrate.go:118-219 treeBuilder.newRange and integrate (the checkpoint root: compact.Range over the leaf hashes, GetRootHash; RFC 6962's empty root for size 0, :161-169), :324-365 tileWriteCache.Visitor and Tiles, :395-407 populatedTile.Set; storage/posix/files.go:418-443 doIntegrate, :485-518 storeTile/writeTile (tile written at layout.TilePath with PartialTileSize), :861-920 garbageCollect (a full tile's partial versions removed); transcribed in tiles.go (an internal package)",
		tdTessera + " testdata/build_log.sh:9-27 the published test log: 15 entries (line 20) appended one at a time with cmd/examples/posix-oneshot, a copy of each checkpoint kept; testdata/log/checkpoint.0 to checkpoint.15, tile/0/000.p/1 to 000.p/15, tile/entries/000.p/1 to 000.p/15 (vendored, SHA-256 pinned)",
		tdTessera + " client/client_test.go:36-37 testOrigin and the log's verifier key; :50-83 mustLoadTestCheckpoints, testLogFetcher and testLogTileFetcher; :85-107 fetchCheckpointShim; :117-134 TestCheckLogStateTracker \"Consistent\" (checkpoints 0, 2, 3, 5, 6, 10, each update proved consistent)",
		tdMerkle + " proof/proof.go:45-159 Inclusion, Consistency (refuses size1 > size2 and size1 = 0, :86-94) and the node lists; proof/verify.go:53-107 VerifyInclusion and RootFromInclusionProof, :109-118 and :146-165 VerifyConsistency and RootFromConsistencyProof (the verdict behind every 'valid'); rfc6962/rfc6962.go:29-66 DefaultHasher (EmptyRoot, HashLeaf, HashChildren)",
	}
}

func notes(b *builder) string {
	return strings.Join([]string{
		fmt.Sprintf("Tessera (%s, the version tesserad pins) builds proofs on the client side from C2SP tlog-tiles hash tiles: client.ProofBuilder takes the node IDs of transparency-dev/merkle's proof.Inclusion or proof.Consistency, fetches the tiles holding them through a TileFetcherFunc, and folds the nodes of an imperfect right edge with proof.Nodes.Rehash. Its clients verify with merkle's proof.VerifyInclusion and proof.VerifyConsistency (%s, which Tessera's go.mod pins); 'valid' is that verdict.", implVersion, merkleVersion),
		"Published cases: Tessera's own test log (testdata/log, written by Tessera's POSIX storage from build_log.sh's 15 entries), whose 16 checkpoints are signed by example.com/log/testdata and verified here. Every inclusion proof in every checkpoint and every consistency proof between two of them is built by ProofBuilder over the published tiles; the four that TestCheckLogStateTracker \"Consistent\" has LogStateTracker build and verify carry upstream_expectation 'valid'. The program reproduces every published tile, entry bundle and checkpoint root from the entries.",
		"Generated cases: logs whose leaf i is the 8-byte big-endian i, of 1 to 20 leaves (every proof), and of 255, 256, 257, 511, 512, 513, 65535, 65536, 65537 and 70000 leaves (the ends, the tile boundaries and their neighbours): partial tiles at levels 0, 1 and 2, full tiles, and the boundaries between them. The tiles and the checkpoint root are made as Tessera's storage makes them when it integrates the leaves (storage/internal/integrate.go, transcribed: an internal package), stored at layout.TilePath in api.HashTile's encoding, and served to ProofBuilder through a TileFetcherFunc that keeps its contract. Each tree's name lists its tiles; each accepted proof's name lists the tiles ProofBuilder fetched, exactly those holding the node IDs in 'subtrees'.",
		fmt.Sprintf("Most other cases are accepted proofs corrupted: a node changed, dropped, added or swapped; another index, size, leaf or root; an index equal to the size; consistency from size 0, a first size above the second, equal sizes with a non-empty path. Their verdicts are merkle's. %d of them still verify, all with a changed tree size at which the path folds the same way: only the root binds a size, and RFC 9162 agrees. The rest are consistency from checkpoint.0 (size 0) to each published checkpoint with the empty path, which ProofBuilder will not build and merkle refuses, and ten cases with a hash that is not 32 bytes.", b.still),
		fmt.Sprintf("Every verdict equals RFC 9162 section 2.1.3.2 or 2.1.4.2 over SHA-256 values (a transcription in the program, which for consistency refuses a first size of 0 and takes the empty proof for equal sizes, as merkle and truestamp_merkle do) but %d: merkle accepts equal sizes with the empty proof and two equal roots that are not 32 bytes (see deviations), so those carry rfc9162_valid false. Every accepted path equals RFC 9162's PATH or PROOF, and every root its MTH.", b.equalSizes),
	}, " ")
}
