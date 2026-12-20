// Copyright (c) 2025-2026 Truestamp, Inc.
// SPDX-License-Identifier: Apache-2.0
//
// Quotes error-message prefixes from github.com/transparency-dev/merkle at
// v0.0.3-0.20261202192759-29b90f24a06d (Apache-2.0, Copyright Google LLC),
// proof/verify.go: "index is beyond size" (:90), "leafHash has unexpected size"
// (:93), "wrong proof size" (:98, :222, :256), "has unexpected size" (:47),
// "size2 (" (:153), "consistency proof from empty tree is meaningless" (:155),
// "size1=size2, but proof is not empty" (:158), "empty proof" (:162), "does not
// match expected root" (:33) and "subRoot has unexpected size" (:207). The
// upstream license is vendored as LICENSE-transparency-dev-merkle; see NOTICE.

package main

// The -ours mode: truestamp_merkle's own known answers (vectors/merkle.json)
// checked through interop/go/ours, the way a Tessera log and its clients would
// compute them. Leaf hashes are tessera.NewEntry's. A root is the one Tessera
// puts in a checkpoint after integrating the leaves into an empty log, and must
// equal what a client computes from the tiles that integration wrote
// (ProofBuilder.SubtreeRoot). Proofs are built by client.ProofBuilder over
// those tiles, fetching exactly the tiles that hold proof.Inclusion's or
// proof.Consistency's node IDs, which are the subtrees. Verification is
// transparency-dev/merkle's.

import (
	"bytes"
	"context"
	"fmt"
	"slices"

	"github.com/transparency-dev/merkle/compact"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/tessera"
	"github.com/truestamp/truestamp-merkle-ex/interop/go/ours"
)

func checkOurs(path string) (string, []string) {
	return ours.Check(path, ours.Impl{
		LeafHash:         func(data []byte) []byte { return tessera.NewEntry(data).LeafHash() },
		Root:             oursRoot,
		InclusionProof:   oursInclusion,
		ConsistencyProof: oursConsistency,
		InclusionSubtrees: func(index, size uint64) ([]ours.Subtree, error) {
			nodes, err := proof.Inclusion(index, size)
			return subtrees(nodes.IDs), err
		},
		ConsistencySubtrees: func(size1, size2 uint64) ([]ours.Subtree, error) {
			nodes, err := proof.Consistency(size1, size2)
			return subtrees(nodes.IDs), err
		},
		VerifyInclusion: func(leafHash []byte, index, size uint64, path [][]byte, root []byte) error {
			return proof.VerifyInclusion(hasher, index, size, leafHash, path, root)
		},
		VerifyConsistency: func(size1, size2 uint64, path [][]byte, root1, root2 []byte) error {
			return proof.VerifyConsistency(hasher, size1, size2, path, root1, root2)
		},
		Reasons: map[string][]string{
			"inclusion:index_out_of_range":  {"index is beyond size"},
			"inclusion:wrong_path_length":   {"wrong proof size"},
			"inclusion:invalid_node":        {"has unexpected size"},
			"inclusion:invalid_leaf":        {"leafHash has unexpected size"},
			"consistency:size_out_of_range": {"size2 (", "consistency proof from empty tree is meaningless"},
			"consistency:wrong_path_length": {"wrong proof size", "size1=size2, but proof is not empty", "empty proof"},
			"consistency:invalid_node":      {"has unexpected size"},
			"consistency:invalid_root":      {"subRoot has unexpected size"},
			"consistency:old_root_mismatch": {"does not match expected root"},
		},
		// Equal sizes return root1 without the 32-byte check every other case makes, so
		// any two equal roots verify. A Tessera client never asks: LogStateTracker.Update
		// returns before verifying when the size has not grown.
		Lax: map[string]string{
			"consistency_refusals: equal sizes, an empty path and an old root of 31 bytes": "transparency-dev/merkle proof/verify.go:156-160: equal sizes return root1 unchecked",
		},
	})
}

func leafHashes(leaves [][]byte) [][]byte {
	out := make([][]byte, len(leaves))
	for i, l := range leaves {
		out[i] = tessera.NewEntry(l).LeafHash()
	}
	return out
}

// oursLog integrates the leaves into an empty log, as Tessera's storage does.
func oursLog(leaves [][]byte) (*tileLog, error) {
	return integrate(leafHashes(leaves))
}

// oursRoot is the checkpoint root of the integrated log, which must equal
// ProofBuilder.SubtreeRoot(0, size) over its tiles.
func oursRoot(leaves [][]byte) ([]byte, error) {
	l, err := oursLog(leaves)
	if err != nil || l.size == 0 {
		return rootOrNil(l), err
	}
	pb, _, err := proofBuilder(l.size, l.tiles)
	if err != nil {
		return nil, err
	}
	fromTiles, err := pb.SubtreeRoot(context.Background(), 0, l.size)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(fromTiles, l.root) {
		return nil, fmt.Errorf("checkpoint root %x, ProofBuilder.SubtreeRoot over the tiles %x", l.root, fromTiles)
	}
	return l.root, nil
}

func rootOrNil(l *tileLog) []byte {
	if l == nil {
		return nil
	}
	return l.root
}

func oursInclusion(leaves [][]byte, index uint64) ([][]byte, error) {
	l, err := oursLog(leaves)
	if err != nil {
		return nil, err
	}
	pb, srv, err := proofBuilder(l.size, l.tiles)
	if err != nil {
		return nil, err
	}
	p, err := pb.InclusionProof(context.Background(), index)
	if err != nil {
		return nil, err
	}
	nodes, _ := proof.Inclusion(index, l.size)
	return p, fetchedExactly(srv, nodes.IDs, l.size)
}

func oursConsistency(leaves [][]byte, size1 uint64) ([][]byte, error) {
	l, err := oursLog(leaves)
	if err != nil {
		return nil, err
	}
	pb, srv, err := proofBuilder(l.size, l.tiles)
	if err != nil {
		return nil, err
	}
	p, err := pb.ConsistencyProof(context.Background(), size1, l.size)
	if err != nil {
		return nil, err
	}
	nodes, _ := proof.Consistency(size1, l.size)
	return p, fetchedExactly(srv, nodes.IDs, l.size)
}

// fetchedExactly fails unless ProofBuilder fetched just the tiles that hold ids.
func fetchedExactly(srv *tileServer, ids []compact.NodeID, size uint64) error {
	fetched, _ := srv.requested()
	if want := tilesOf(ids, size); !slices.Equal(fetched, want) {
		return fmt.Errorf("ProofBuilder fetched %v, the nodes are in %v", fetched, want)
	}
	return nil
}
