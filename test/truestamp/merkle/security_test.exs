# Copyright (c) 2025-2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Merkle.SecurityTest do
  # The properties SECURITY.md relies on, over random trees of random leaf data.
  use ExUnit.Case, async: true
  use ExUnitProperties

  import Truestamp.Merkle.TestHelpers

  alias Truestamp.Merkle
  alias Truestamp.Merkle.Generators

  defp tree_and_leaf(leaves_generator \\ Generators.leaves()) do
    gen all(
          leaves <- leaves_generator,
          m <- integer(0..(length(leaves) - 1))
        ) do
      tree = Merkle.new(leaves)
      {:ok, proof} = Merkle.inclusion_proof(tree, m)
      {tree, Enum.at(leaves, m), proof}
    end
  end

  property "a proof verifies against its tree's head, and no other size's" do
    check all({tree, leaf, proof} <- tree_and_leaf(), other <- integer(0..200)) do
      assert Merkle.verify_inclusion(leaf, proof, Merkle.tree_head(tree))

      if other != Merkle.size(tree),
        do: refute(Merkle.verify_inclusion(leaf, proof, {other, root_of(tree)}))
    end
  end

  property "changing any one bit of any node of any leaf's path makes it fail" do
    check all(
            {tree, leaf, proof} <- tree_and_leaf(Generators.leaves(70, 2)),
            i <- integer(0..(length(proof.inclusion_path) - 1)),
            bit <- integer(0..255),
            max_runs: 500
          ) do
      path = List.update_at(proof.inclusion_path, i, &flip(&1, bit))

      refute Merkle.verify_inclusion(
               leaf,
               %{proof | inclusion_path: path},
               Merkle.tree_head(tree)
             )
    end
  end

  property "changing any one bit of any node, or of the old root, makes a consistency proof fail" do
    check all(
            leaves <- Generators.leaves(70, 2),
            m <- integer(1..(length(leaves) - 1)),
            bit <- integer(0..255),
            k <- integer(0..64),
            max_runs: 500
          ) do
      tree = Merkle.new(leaves)
      {:ok, old_root} = Merkle.root(tree, m)
      {:ok, proof} = Merkle.consistency_proof(tree, m, length(leaves))
      i = rem(k, length(proof.consistency_path))
      path = List.update_at(proof.consistency_path, i, &flip(&1, bit))

      refute Merkle.verify_consistency(
               {m, old_root},
               %{proof | consistency_path: path},
               Merkle.tree_head(tree)
             )

      refute Merkle.verify_consistency({m, flip(old_root, bit)}, proof, Merkle.tree_head(tree))
    end
  end

  property "dropping, adding or reordering nodes makes any leaf's path fail" do
    check all({tree, leaf, proof} <- tree_and_leaf(Generators.leaves(70, 2))) do
      [first | rest] = proof.inclusion_path

      for path <- [rest, [first | proof.inclusion_path], rest ++ [first]],
          path != proof.inclusion_path do
        refute Merkle.verify_inclusion(
                 leaf,
                 %{proof | inclusion_path: path},
                 Merkle.tree_head(tree)
               )
      end
    end
  end

  property "a proof moved to another index of a tree of distinct leaves fails" do
    # With a repeated leaf it can verify: in ["a", "a"], leaf 0's sibling is leaf 1's
    # hash, which is its own. The proof then shows the data is in the tree, at either
    # place, which is true.
    distinct = uniq_list_of(Generators.leaf_data(), min_length: 2, max_length: 40)

    check all({tree, leaf, proof} <- tree_and_leaf(distinct)) do
      for other <- 0..(Merkle.size(tree) - 1), other != proof.leaf_index do
        refute Merkle.verify_inclusion(leaf, %{proof | leaf_index: other}, Merkle.tree_head(tree))
      end
    end
  end

  property "a proof from one tree fails against another tree's root" do
    check all(
            a <- Generators.leaves(),
            b <- Generators.leaves(),
            a != b,
            m <- integer(0..(length(a) - 1))
          ) do
      {:ok, proof} = Merkle.inclusion_proof(Merkle.new(a), m)

      refute Merkle.verify_inclusion(
               Enum.at(a, m),
               proof,
               {length(a), root_of(Merkle.new(b))}
             )
    end
  end

  property "an interior node can never pose as leaf data" do
    # A node's hash is SHA-256(0x01 || left || right). Given as leaf data it is hashed
    # again, with 0x00, so it stands in for nothing, at any position. Given as
    # {:leaf_hash, node} it skips that prefix and can verify, which is why only a leaf hash
    # the caller computed may be given that way.
    check all(leaves <- Generators.leaves(70, 2)) do
      tree = Merkle.new(leaves)
      {:ok, node} = Merkle.root(tree, 2)

      for size <- 1..length(leaves), index <- 0..(size - 1) do
        {:ok, proof} = Merkle.inclusion_proof(tree, index, size)
        {:ok, sized_root} = Merkle.root(tree, size)
        refute Merkle.verify_inclusion(node, proof, {size, sized_root})
        refute Merkle.verify_inclusion(hex(node), proof, {size, sized_root})
      end

      # The node over leaves 0 and 1, as the one leaf of a one-leaf tree, "reaches" the
      # two-leaf root.
      single = %{leaf_index: 0, tree_size: 1, inclusion_path: []}
      assert Merkle.verify_inclusion({:leaf_hash, node}, single, {1, node})
      refute Merkle.verify_inclusion(node, single, {1, node})
    end
  end

  property "a consistency proof holds only for a tree that extends the old one" do
    check all(
            leaves <- Generators.leaves(40),
            m <- integer(1..length(leaves)),
            i <- integer(0..(length(leaves) - 1)),
            replacement <- Generators.leaf_data(),
            replacement != Enum.at(leaves, i)
          ) do
      n = length(leaves)
      tree = Merkle.new(leaves)
      {:ok, old_root} = Merkle.root(tree, m)
      {:ok, proof} = Merkle.consistency_proof(tree, m, n)
      old_head = {m, old_root}
      assert Merkle.verify_consistency(old_head, proof, Merkle.tree_head(tree))

      forked = Merkle.new(List.replace_at(leaves, i, replacement))
      {:ok, forked_proof} = Merkle.consistency_proof(forked, m, n)

      if i < m do
        # The fork rewrote a leaf the old tree holds: no proof from it reaches the old root.
        refute Merkle.verify_consistency(old_head, forked_proof, Merkle.tree_head(forked))
      else
        # It appended something else: it does extend the old tree, but not to this root.
        assert Merkle.verify_consistency(old_head, forked_proof, Merkle.tree_head(forked))
        refute Merkle.verify_consistency(old_head, forked_proof, Merkle.tree_head(tree))
      end
    end
  end
end
