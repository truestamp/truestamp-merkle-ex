// Copyright (c) 2025-2026 Truestamp, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

// The independent RFC 9162 section 2.1 reference is interop/go/ours', written from
// the RFC text with crypto/sha256 only; it shares no code with sigsum-go. The
// program uses it to give every case in the fixture file its RFC 9162 verdict
// (section 2.1.3.2 for inclusion, 2.1.4.2 for consistency), which must be sigsum's
// unless the case carries rfc9162_valid, and to show that sigsum's roots, audit
// paths and consistency proofs are RFC 9162 MTH, PATH and PROOF (the ref functions
// below). The same reference over sigsum's own hash functions builds the trees
// merkle.Tree cannot hold (the sigsum functions below): its shape code is ours,
// every hash is sigsum's.

import (
	"github.com/truestamp/truestamp-merkle-ex/interop/go/ours"
	"sigsum.org/sigsum-go/pkg/crypto"
	"sigsum.org/sigsum-go/pkg/merkle"
)

var sigsumHashes = ours.Reference{
	Leaf: func(d []byte) []byte { h := merkle.HashLeafNode(d); return h[:] },
	Node: func(l, r []byte) []byte {
		h := merkle.HashInteriorNode((*crypto.Hash)(l), (*crypto.Hash)(r))
		return h[:]
	},
	Empty: func() []byte { h := merkle.HashEmptyTree(); return h[:] },
}

func refLeaf(data []byte) crypto.Hash      { return crypto.Hash(ours.RFC9162.Leaf(data)) }
func refNode(l, r crypto.Hash) crypto.Hash { return crypto.Hash(ours.RFC9162.Node(l[:], r[:])) }

func refMTH(leaves []crypto.Hash) crypto.Hash              { return typedMTH(ours.RFC9162, leaves) }
func refPath(m int, leaves []crypto.Hash) []crypto.Hash    { return typedPath(ours.RFC9162, m, leaves) }
func refProof(m int, leaves []crypto.Hash) []crypto.Hash   { return typedProof(ours.RFC9162, m, leaves) }
func sigsumMTH(leaves []crypto.Hash) crypto.Hash           { return typedMTH(sigsumHashes, leaves) }
func sigsumPath(m int, leaves []crypto.Hash) []crypto.Hash { return typedPath(sigsumHashes, m, leaves) }

// sigsumProof is PROOF(m, D[n]), for 0 < m <= n.
func sigsumProof(m int, leaves []crypto.Hash) []crypto.Hash {
	return typedProof(sigsumHashes, m, leaves)
}

func typedMTH(r ours.Reference, leaves []crypto.Hash) crypto.Hash {
	return crypto.Hash(r.MTH(ours.Bytes(leaves)))
}

func typedPath(r ours.Reference, m int, leaves []crypto.Hash) []crypto.Hash {
	return ours.Hashes[crypto.Hash](r.Path(uint64(m), ours.Bytes(leaves)))
}

func typedProof(r ours.Reference, m int, leaves []crypto.Hash) []crypto.Hash {
	return ours.Hashes[crypto.Hash](r.Proof(uint64(m), ours.Bytes(leaves)))
}

func refVerify(leaf crypto.Hash, index, size uint64, root crypto.Hash, path []crypto.Hash) bool {
	return ours.RFC9162.VerifyInclusion(leaf[:], index, size, ours.Bytes(path), root[:])
}

func refVerifyConsistency(first, second uint64, firstHash, secondHash crypto.Hash, path []crypto.Hash) bool {
	return ours.RFC9162.VerifyConsistency(first, second, ours.Bytes(path), firstHash[:], secondHash[:])
}
