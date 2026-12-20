# Copyright (c) 2025-2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Merkle.Tree do
  @moduledoc false

  # An in-memory tree over leaf hashes in index order, built level by level: each
  # adjacent pair of a level is hashed into the next, and an unpaired last node is carried
  # up unchanged. That builds exactly RFC 9162 section 2.1.1's tree: no padding, no filler.
  #
  # Every level is kept, bottom first, as a tuple in a tuple, so any node is two elem/2
  # calls away. Node i of level h covers leaves i * 2^h to min((i + 1) * 2^h, size) - 1.
  # When that range is full, the node is the perfect subtree {h, i}; when it is not (only
  # the last node of a level can fall short), its hash is still RFC 9162's hash of the
  # range, which is what lets a proof at the tree's own size skip rehashing its right edge.

  alias Truestamp.Merkle.{Hash, Shape}

  @typedoc "A tree's fields, which `Truestamp.Merkle` keeps in its opaque struct."
  @type fields :: %{size: non_neg_integer(), levels: tuple(), root: <<_::256>>}

  @typedoc "What proofs read from a tree: its size and levels."
  @type source :: %{size: non_neg_integer(), levels: tuple()}

  @doc """
  The tree over leaf hashes already in index order. The caller has checked that each is
  32 bytes.
  """
  @spec build([<<_::256>>]) :: fields()
  def build([]), do: %{size: 0, levels: {}, root: Hash.empty_root()}

  def build(leaf_hashes) do
    levels = levels(leaf_hashes, [])
    top = elem(levels, tuple_size(levels) - 1)
    %{size: tuple_size(elem(levels, 0)), levels: levels, root: elem(top, 0)}
  end

  defp levels([_root] = level, built), do: [List.to_tuple(level) | built] |> finish()
  defp levels(level, built), do: levels(pair_up(level), [List.to_tuple(level) | built])

  defp finish(built), do: built |> Enum.reverse() |> List.to_tuple()

  # Hashes adjacent nodes left to right; an unpaired last node moves up unchanged.
  defp pair_up([left, right | rest]), do: [Hash.node(left, right) | pair_up(rest)]
  defp pair_up(unpaired), do: unpaired

  @doc """
  The hash of the perfect subtree `{level, index}`, which the caller has checked lies
  inside the tree.
  """
  @spec subtree(source(), Shape.subtree()) :: <<_::256>>
  def subtree(%{levels: levels}, {level, index}), do: levels |> elem(level) |> elem(index)

  @doc """
  The hash of a range of leaves that ends at the tree's own last leaf, read straight from
  the level that holds the node over it: no rehashing.
  """
  @spec right_edge(source(), Shape.range()) :: <<_::256>>
  def right_edge(tree, range), do: subtree(tree, Shape.covering_node(range))
end
