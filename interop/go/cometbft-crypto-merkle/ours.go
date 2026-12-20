// Copyright (c) 2025-2026 Truestamp, Inc.
// SPDX-License-Identifier: Apache-2.0
//
// Quotes error-message fragments from github.com/cometbft/cometbft at v1.0.1
// (Apache-2.0), crypto/merkle/proof.go: "leaf length" (:158), "aunt#" (:167),
// "invalid index" (:208), "unexpected inner hashes" (:215) and "expected at least
// one inner hash" (:220). License text: LICENSE-cometbft. See NOTICE.

package main

// The -ours mode: truestamp_merkle's own known answers (vectors/merkle.json)
// checked with crypto/merkle, through interop/go/ours.
//
// Roots come from HashFromByteSlices, which must agree with
// HashFromByteSlicesIterative and with the root ProofsFromByteSlices returns.
// Inclusion proofs come from ProofsFromByteSlices. A proof is checked the way
// cometbft takes one from the wire: Proof.ValidateBasic (which ProofFromProto runs,
// proof.go:188-201), then Proof.Verify. Verify takes the leaf's data, not its hash:
// every case goes through implVerifyLeafHash (impl.go), Verify with the leaf-data step
// left out, and each whose leaf data the file gives through Verify itself too. The
// package has no consistency proofs.
//
// Proof carries Total and Index as int64, so a case past 2^63 - 1 is not asked; the
// program pins how many there are. Proof.Verify alone checks no hash length;
// ValidateBasic does.

import (
	"bytes"
	"errors"
	"fmt"
	"math"

	"github.com/cometbft/cometbft/crypto/merkle"
	"github.com/truestamp/truestamp-merkle-ex/interop/go/ours"
)

func checkOurs(path string) (string, []string) {
	// proof is the merkle.Proof cometbft takes from the wire: ProofFromProto runs
	// ValidateBasic on it first.
	proof := func(leafHash []byte, index, size uint64, path [][]byte) (merkle.Proof, error) {
		p := merkle.Proof{Total: int64(size), Index: int64(index), LeafHash: leafHash, Aunts: path}
		return p, p.ValidateBasic()
	}
	return ours.Check(path, ours.Impl{
		LeafHash:       cmtLeafHash,
		Root:           oursRoot,
		InclusionProof: oursInclusion,
		VerifyInclusion: func(leafHash []byte, index, size uint64, path [][]byte, root []byte) error {
			p, err := proof(leafHash, index, size, path)
			if err != nil {
				return err
			}
			_, err = implVerifyLeafHash(leafHash, p.Index, p.Total, path, root)
			return err
		},
		VerifyInclusionData: func(data []byte, index, size uint64, path [][]byte, root []byte) error {
			p, err := proof(cmtLeafHash(data), index, size, path)
			if err != nil {
				return err
			}
			return p.Verify(root, data)
		},
		MaxSize: math.MaxInt64,
		PastMax: 6,
		Reasons: map[string][]string{
			"inclusion:index_out_of_range": {"invalid index"},
			"inclusion:wrong_path_length":  {"unexpected inner hashes", "expected at least one inner hash"},
			"inclusion:invalid_node":       {"aunt#"},
			"inclusion:invalid_leaf":       {"leaf length"},
		},
	})
}

// oursRoot is HashFromByteSlices, which must equal HashFromByteSlicesIterative and
// ProofsFromByteSlices' root.
func oursRoot(leaves [][]byte) ([]byte, error) {
	root := merkle.HashFromByteSlices(leaves)
	if it := merkle.HashFromByteSlicesIterative(leaves); !bytes.Equal(it, root) {
		return nil, fmt.Errorf("HashFromByteSlices %x, HashFromByteSlicesIterative %x", root, it)
	}
	if pr, _ := merkle.ProofsFromByteSlices(leaves); !bytes.Equal(pr, root) {
		return nil, fmt.Errorf("HashFromByteSlices %x, ProofsFromByteSlices %x", root, pr)
	}
	return root, nil
}

// oursInclusion is ProofsFromByteSlices' proof for the leaf at index.
func oursInclusion(leaves [][]byte, index uint64) ([][]byte, error) {
	_, proofs := merkle.ProofsFromByteSlices(leaves)
	if index >= uint64(len(proofs)) {
		return nil, errors.New("index past the leaves")
	}
	p := proofs[index]
	if p.Total != int64(len(leaves)) || p.Index != int64(index) || !bytes.Equal(p.LeafHash, cmtLeafHash(leaves[index])) {
		return nil, fmt.Errorf("ProofsFromByteSlices gives a proof of total %d, index %d, leaf hash %x", p.Total, p.Index, p.LeafHash)
	}
	return p.Aunts, nil
}
