<!--
Copyright (c) 2025-2026 Truestamp, Inc.
SPDX-License-Identifier: Apache-2.0
-->

# Changelog

## 0.2.0

0.2.0 makes this library a general RFC 9162 Merkle library, aligned with
transparency-dev/merkle and Tessera, for every Truestamp component that builds or checks
these trees. The API changes; the hashing does not.

**Nothing stored needs migrating.** Given the same leaves in the same order, 0.2.0 computes
every root and path 0.1.0 did, and `inclusion_proof_from_binary/1` reads 0.1.0's binary
proofs byte for byte. `test/truestamp/merkle/compat_test.exs` checks this against every
value in 0.1.0's known answers, and that every proof 0.1.0 refused is still refused.

### Added

- Consistency proofs: `consistency_proof/3`, `verify_consistency/4`,
  `root_from_consistency_proof/3`, and their binary form.
- Sources: proofs and roots from a tree, or from a function returning perfect-subtree
  hashes, such as one that reads a tlog-tiles log. `root/2` gives the root of any prefix.
  `inclusion_subtrees/2` and `consistency_subtrees/2` list what a proof will fetch, in
  transparency-dev/merkle's `Nodes.IDs` order, and `root_subtrees/1` what a root will.
- Leaf data of any length, and `from_leaf_hashes/1` and `{:leaf_hash, hash}` for callers
  that hold only leaf hashes.
- `leaf_hash/1`, `node_hash/2` and `empty_root/0`.
- Tree heads: `tree_head/1` gives a tree's `{size, root}`, and `verify_inclusion/4` and
  `verify_consistency/4` take the trusted heads and accept a proof only at their sizes,
  since a root does not reveal its tree's size.
- Text at the edge: `encode_hash/2` and `decode_hash/2` for a hash, and
  `encode_inclusion_proof/2`, `decode_inclusion_proof/3` and the consistency pair for a
  proof, in lowercase hex or padded standard base64, strict and named by the caller.
- Typespecs for every refusal (`inclusion_error`, `consistency_error`,
  `inclusion_decode_error`, `consistency_decode_error`, `inclusion_binary_error` and
  `consistency_binary_error`), guards in the function heads, and results the type checker
  can see, so the compiler and dialyzer catch an argument of the wrong type, such as a bare
  root where a tree head belongs, and a match on a result that cannot happen.
- Conformance: the known answers now cover consistency proofs, proofs at sizes up to
  2^64 - 1, and both kinds' refusals, and all eight Go interop programs check them with
  their implementation's own functions. New programs cover transparency-dev/merkle at the
  version Tessera uses, Tessera reading tiles, x/mod's sumdb/tlog and sigsum-go, which
  also add consistency cases of their own.

### Changed

| 0.1.0 | 0.2.0 |
|---|---|
| `new([%{"key" => k, "hash" => hex}, ...])`, sorted by key | `new([data, ...])`, in the order given; sort first if you need an order |
| `root(tree)` returns 64 hex characters | `tree_head(tree)` returns `{size, root}`, the root as 32 bytes; `encode_hash(root, :hex)` spells it |
| `proof(tree, key)` returns a proof | `inclusion_proof(tree, index)` returns `{:ok, proof}` |
| proof `path`, nodes in hex | proof `inclusion_path`, nodes as 32 bytes (RFC 9162's field name) |
| `verify(digest_hex, proof, root_hex, max_steps: n)` | `verify_inclusion(digest, proof, {tree_size, root}, max_path_length: n)`, with `digest` and `root` from `decode_hash(hex, :hex)` |
| `walk(digest_hex, proof, opts)` returns `{:ok, root_hex}` | `root_from_inclusion_proof(digest, proof, opts)` returns `{:ok, root}`, 32 bytes |
| `{:error, :invalid_leaf}` for a digest that is not hex | `decode_hash(digest_hex, :hex)` refuses it first, with `{:error, :invalid_hash}` |
| `{:error, :too_many_steps}` | `{:error, :path_too_long}` |
| `{:error, :invalid_proof}` for `tree_size` 0 | `{:error, :index_out_of_range}`: no index is below 0 |
| `proof_to_binary/1`, `proof_from_binary/1` | `inclusion_proof_to_binary/1`, `inclusion_proof_from_binary/1`, the same bytes |
| a proof with hex nodes, verified directly | `decode_inclusion_proof(proof, :hex)`, then verify; `encode_inclusion_proof(proof, :hex)` writes one |
| a wrong argument type returned an error | it raises `FunctionClauseError`, as does a tree head or old root of the wrong types, or a proof encoder given a term that is not a proof; untrusted leaves, proofs, text and binaries still never raise |

A 0.1.0 tree, rebuilt:

```elixir
leaves =
  entries
  |> Enum.sort_by(& &1["key"])
  |> Enum.map(&Base.decode16!(&1["hash"], case: :lower))

tree = Truestamp.Merkle.new(leaves)
```

The leaf index is then the entry's position in the sorted list. 0.1.0 refused a repeated
key; 0.2.0 takes any leaves, so check for repeats before building if you relied on that.

A consistency proof from size 0 is refused, as RFC 9162 refuses it. Every tree extends
the empty one, so a client that checks a log from its first checkpoint handles an old
size of 0 before calling `verify_consistency/4` or `consistency_subtrees/2`.

### Removed

- Keys, and everything about them: the key rules, the duplicate-key check, sorting, and
  `proof/2`'s lookup by key. Order is the caller's.
- The 40-level depth cap. Sizes are bounded by 2^64 - 1, and a tree in memory by memory.

## 0.1.0

The first version: RFC 9162 trees over 32-byte digests sorted by key, with inclusion
proofs, their binary form, and known answers checked against six Go implementations.
