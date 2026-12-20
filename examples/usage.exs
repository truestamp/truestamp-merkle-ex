# Copyright (c) 2025-2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

# Truestamp.Merkle from end to end: build a tree, prove a leaf, verify the proof, grow the
# tree and prove the old one is its prefix, catch a log that rewrote its history, prove
# from a log's stored subtree hashes, and store and read proofs. Run it with
# `mix run examples/usage.exs` (or `task example`). Each step checks its own result, so
# the script stops if anything differs from what it shows.

alias Truestamp.Merkle

# 1. Leaves. A leaf is any binary, in the order given; the library never sorts. Here each
#    is a record's SHA-256 digest, sorted by record id the way Truestamp orders a block.
documents = %{
  "invoice-2026-001" => "Invoice 2026-001: 3 widgets, 42.00 USD",
  "invoice-2026-002" => "Invoice 2026-002: 1 gadget, 17.50 USD",
  "receipt-2026-001" => "Receipt 2026-001: paid in full"
}

ids = documents |> Map.keys() |> Enum.sort()
leaves = Enum.map(ids, &:crypto.hash(:sha256, documents[&1]))

# 2. Build the tree and publish its tree head: its size and root together. Verification
#    takes the head, since no one can read a tree's size out of its root.
tree = Merkle.new(leaves)
head = Merkle.tree_head(tree)
{size, root} = head
IO.puts("head:  #{size} leaves, root #{Merkle.encode_hash(root, :hex)}")

# 3. Prove one leaf. The proof is its index, the tree's size and the audit path, bottom
#    to top.
index = Enum.find_index(ids, &(&1 == "invoice-2026-002"))
{:ok, proof} = Merkle.inclusion_proof(tree, index)
%{leaf_index: 1, tree_size: 3, inclusion_path: [_, _]} = proof

IO.puts(
  "proof: leaf #{proof.leaf_index} of #{proof.tree_size}, #{length(proof.inclusion_path)} nodes"
)

# 4. Verify it. Anyone holding the leaf, the proof and a tree head they trust can.
leaf = :crypto.hash(:sha256, documents["invoice-2026-002"])
true = Merkle.verify_inclusion(leaf, proof, head)
IO.puts("verify_inclusion(invoice-2026-002): true")

# 5. A changed leaf fails, as does the proof against a head of another size, and
#    root_from_inclusion_proof/3 names why a malformed proof was refused.
changed = :crypto.hash(:sha256, "Invoice 2026-002: 1 gadget, 99.50 USD")
false = Merkle.verify_inclusion(changed, proof, head)
false = Merkle.verify_inclusion(leaf, proof, {4, root})
IO.puts("verify_inclusion(a changed invoice, or another size): false")

short = %{proof | inclusion_path: tl(proof.inclusion_path)}
{:error, :wrong_path_length} = Merkle.root_from_inclusion_proof(leaf, short)
IO.puts("root_from_inclusion_proof(a proof missing a node): {:error, :wrong_path_length}")

# 6. Grow the tree, and prove the old tree is the new one's first three leaves. A
#    verifier holding the old head and a new one checks the proof before trusting the new
#    head: this is how a client follows a log, and how a witness checks it.
refund = :crypto.hash(:sha256, "Receipt 2026-002: refund")
grown = Merkle.new(leaves ++ [refund])
new_head = Merkle.tree_head(grown)
{:ok, consistency} = Merkle.consistency_proof(grown, 3, 4)
%{tree_size_1: 3, tree_size_2: 4, consistency_path: [_, _, _]} = consistency
true = Merkle.verify_consistency(head, consistency, new_head)
IO.puts("verify_consistency(3 leaves to 4): true")

# 7. A log that rewrote history cannot give that proof. Here it changed an old invoice and
#    appended the refund: its proof from 3 leaves rebuilds an old root that is not the one
#    the verifier holds, and root_from_consistency_proof/3 says so.
forged_leaves = List.replace_at(leaves, 1, changed) ++ [refund]
forged = Merkle.new(forged_leaves)
forged_head = Merkle.tree_head(forged)
{:ok, forged_proof} = Merkle.consistency_proof(forged, 3, 4)
false = Merkle.verify_consistency(head, forged_proof, forged_head)
{:error, :old_root_mismatch} = Merkle.root_from_consistency_proof(root, forged_proof)
IO.puts("verify_consistency(a rewritten history): false, :old_root_mismatch")

# 8. Prove from a log's stored hashes instead of a tree in memory. A log on C2SP
#    tlog-tiles stores its tree in tiles, from which a client reads the hash of any
#    perfect subtree, {level, index}. consistency_subtrees/2 lists the ones a proof
#    needs, so a client fetches exactly those, then builds the proof from a function that
#    answers with them. Here a map computed from the grown tree stands in for the tiles.
{:ok, needed} = Merkle.consistency_subtrees(3, 4)

all_leaves = leaves ++ [refund]

tiles =
  Map.new(needed, fn {level, index} = subtree ->
    count = Integer.pow(2, level)

    {_size, hash} =
      all_leaves |> Enum.slice(index * count, count) |> Merkle.new() |> Merkle.tree_head()

    {subtree, hash}
  end)

{:ok, ^consistency} = Merkle.consistency_proof(&Map.fetch!(tiles, &1), 3, 4)
IO.puts("consistency_proof(from #{map_size(tiles)} stored subtree hashes): the same proof")

# 9. Store and read proofs. The binary form suits a database column. In text, hashes are
#    hex or base64, and the caller always names which: encode_inclusion_proof/2 spells a
#    proof's nodes, and decode_inclusion_proof/3 takes the proof's atom keys and the
#    encoding, and checks every value before any hashing.
binary = Merkle.inclusion_proof_to_binary(proof)
{:ok, ^proof} = Merkle.inclusion_proof_from_binary(binary)
IO.puts("binary form: #{byte_size(binary)} bytes")

consistency_binary = Merkle.consistency_proof_to_binary(consistency)
{:ok, ^consistency} = Merkle.consistency_proof_from_binary(consistency_binary)
IO.puts("consistency binary form: #{byte_size(consistency_binary)} bytes")

json = proof |> Merkle.encode_inclusion_proof(:base64) |> JSON.encode!()
decoded = JSON.decode!(json)

{:ok, ^proof} =
  Merkle.decode_inclusion_proof(
    %{
      leaf_index: decoded["leaf_index"],
      tree_size: decoded["tree_size"],
      inclusion_path: decoded["inclusion_path"]
    },
    :base64
  )

IO.puts("decode_inclusion_proof(the proof read back from JSON): {:ok, proof}")
