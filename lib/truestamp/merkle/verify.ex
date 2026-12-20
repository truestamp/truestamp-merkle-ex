# Copyright (c) 2025-2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Merkle.Verify do
  @moduledoc false

  # Verification of inclusion proofs (RFC 9162 section 2.1.3.2) and consistency proofs
  # (section 2.1.4.2), computed as transparency-dev/merkle's RootFromInclusionProof and
  # RootFromConsistencyProof compute them: Shape splits a proof into the nodes below the
  # level where the paths to the leaf and to the tree's last leaf part ("inner"), each
  # folded on the side the index's bit at its level says, and the nodes above it
  # ("border"), each a left sibling.
  #
  # Every input but the tree heads may come from a stranger; Truestamp.Merkle's function
  # heads check the heads' types. Parse checks the rest, in the documented order and with
  # the path's exact length, before anything is hashed, so the folds below always get the
  # number of nodes the split names. A verifier compares the proof's sizes with the heads'
  # before it hashes. Nothing here raises except on invalid options.
  #
  # The RFC's own loops, which find each node's side step by step and check the length as
  # they go, are in test/support/rfc9162.ex, which the tests and vectors/generate.exs
  # hold this to.

  import Bitwise

  require Truestamp.Merkle.Hash

  alias Truestamp.Merkle.{Hash, Parse, Shape}

  @doc "The root an inclusion proof reaches from a leaf. See `Truestamp.Merkle`."
  @spec root_from_inclusion(term(), term(), keyword()) :: {:ok, <<_::256>>} | {:error, atom()}
  def root_from_inclusion(leaf, proof, opts) do
    max = Parse.inclusion_cap!(opts)

    with :ok <- leaf(leaf),
         {:ok, proof} <- Parse.inclusion(proof, :raw, max),
         do: {:ok, inclusion_root(leaf, proof)}
  end

  @doc """
  Whether an inclusion proof reaches the root of `{size, root}` from a leaf, at that size.
  See `Truestamp.Merkle`.
  """
  @spec inclusion?(term(), term(), {integer(), binary()}, keyword()) :: boolean()
  def inclusion?(leaf, proof, {size, root}, opts) do
    max = Parse.inclusion_cap!(opts)

    with :ok <- leaf(leaf),
         {:ok, %{tree_size: ^size} = proof} when Hash.hash?(root) <-
           Parse.inclusion(proof, :raw, max) do
      :crypto.hash_equals(inclusion_root(leaf, proof), root)
    else
      _refused_or_another_head -> false
    end
  end

  # The leaf: data of any length, or a leaf hash the caller computed. Checked before the
  # proof, and hashed only once the proof is.
  defp leaf({:leaf_hash, hash}) when Hash.hash?(hash), do: :ok
  defp leaf(data) when is_binary(data), do: :ok
  defp leaf(_neither), do: {:error, :invalid_leaf}

  defp inclusion_root(leaf, %{leaf_index: index, tree_size: size, inclusion_path: path}) do
    {inner, _border} = Shape.inclusion_split(index, size)
    chain_inner(leaf_hash(leaf), path, index, inner)
  end

  defp leaf_hash({:leaf_hash, hash}), do: hash
  defp leaf_hash(data), do: Hash.leaf(data)

  @doc "The new root a consistency proof reaches from the old. See `Truestamp.Merkle`."
  @spec root_from_consistency(binary(), term(), keyword()) ::
          {:ok, <<_::256>>} | {:error, atom()}
  def root_from_consistency(old_root, proof, opts) do
    max = Parse.consistency_cap!(opts)

    with :ok <- old_root(old_root),
         {:ok, proof} <- Parse.consistency(proof, :raw, max),
         do: consistency_root(proof, old_root)
  end

  @doc "Whether a consistency proof takes one tree head to another. See `Truestamp.Merkle`."
  @spec consistency?({integer(), binary()}, term(), {integer(), binary()}, keyword()) ::
          boolean()
  def consistency?({size_1, old_root}, proof, {size_2, new_root}, opts) do
    max = Parse.consistency_cap!(opts)

    with :ok <- old_root(old_root),
         {:ok, %{tree_size_1: ^size_1, tree_size_2: ^size_2} = proof} when Hash.hash?(new_root) <-
           Parse.consistency(proof, :raw, max),
         {:ok, reached} <- consistency_root(proof, old_root) do
      :crypto.hash_equals(reached, new_root)
    else
      _refused_or_another_head -> false
    end
  end

  defp old_root(hash) when Hash.hash?(hash), do: :ok
  defp old_root(_not_a_hash), do: {:error, :invalid_root}

  # Equal sizes: the path is empty (Parse checked it) and the new tree is the old one.
  defp consistency_root(%{tree_size_1: size, tree_size_2: size}, old_root), do: {:ok, old_root}

  # The path is the root of the old tree's rightmost perfect subtree (the seed), left out
  # when that subtree is the whole old tree, then that subtree's inclusion proof in the
  # new tree from its own level up. The inner nodes on the subtree's left rebuild the old
  # root; all of them rebuild the new.
  defp consistency_root(proof, old_root) do
    %{tree_size_1: size_1, tree_size_2: size_2, consistency_path: path} = proof
    {seed_nodes, shift, inner, _border} = Shape.consistency_split(size_1, size_2)
    [seed | path] = if seed_nodes == 0, do: [old_root | path], else: path
    mask = (size_1 - 1) >>> shift

    if :crypto.hash_equals(chain_inner_right(seed, path, mask, inner), old_root),
      do: {:ok, chain_inner(seed, path, mask, inner)},
      else: {:error, :old_root_mismatch}
  end

  # transparency-dev/merkle's chainInner over the first `inner` nodes: node i is the
  # sibling at level i, on the left when bit i of index is set. The rest are the border.
  defp chain_inner(hash, border, _index, 0), do: chain_border(hash, border)

  defp chain_inner(hash, [node | rest], index, inner) when (index &&& 1) == 0,
    do: chain_inner(Hash.node(hash, node), rest, index >>> 1, inner - 1)

  defp chain_inner(hash, [node | rest], index, inner),
    do: chain_inner(Hash.node(node, hash), rest, index >>> 1, inner - 1)

  # chainInnerRight: only the inner siblings on the left, which the old tree also holds.
  defp chain_inner_right(hash, border, _index, 0), do: chain_border(hash, border)

  defp chain_inner_right(hash, [_node | rest], index, inner) when (index &&& 1) == 0,
    do: chain_inner_right(hash, rest, index >>> 1, inner - 1)

  defp chain_inner_right(hash, [node | rest], index, inner),
    do: chain_inner_right(Hash.node(node, hash), rest, index >>> 1, inner - 1)

  # chainBorderRight: every border node is a left sibling.
  defp chain_border(hash, nodes), do: Enum.reduce(nodes, hash, &Hash.node/2)
end
