# Copyright (c) 2025-2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Merkle.Prove do
  @moduledoc false

  # Roots and proofs from a source of perfect-subtree hashes, the one generator for both
  # an in-memory tree and a log's tiles. Shape names the ranges a proof's nodes cover, and
  # each range is folded from its perfect subtrees, as transparency-dev/merkle's
  # Nodes.Rehash does: one fetch for a perfect range, a fold for the one range at a tree's
  # right edge that is not. A perfect subtree's hash never changes as a tree grows, so a
  # source for a larger tree serves every smaller size.
  #
  # A source is {:tree, tree}, an in-memory tree, or {:fun, fun}, a function from
  # {level, index} to that subtree's hash. An in-memory tree answers a right-edge range at
  # its own size straight from its levels, with no rehashing; at a smaller size it is
  # folded like any other source.
  #
  # Every argument here is an integer: Truestamp.Merkle's function heads check that.

  require Truestamp.Merkle.Hash
  require Truestamp.Merkle.Shape

  alias Truestamp.Merkle.{Hash, Shape, Tree}

  @type source :: {:tree, Tree.source()} | {:fun, (Shape.subtree() -> term())}

  @doc "The root of the tree of `size` leaves."
  @spec root(source(), integer()) :: {:ok, <<_::256>>} | {:error, atom()}
  def root(_source, 0), do: {:ok, Hash.empty_root()}

  def root(source, size) do
    with :ok <- servable(source, size),
         {:ok, [range]} <- root_ranges(size),
         do: fetching(source, &range(&1, range))
  end

  @doc """
  The inclusion path of `index` in the tree of `size` leaves. A size the source cannot
  serve is refused before the index is checked.
  """
  @spec inclusion(source(), integer(), integer()) :: {:ok, [<<_::256>>]} | {:error, atom()}
  def inclusion(source, index, size) do
    with :ok <- servable(source, size),
         {:ok, ranges} <- inclusion_ranges(index, size),
         do: path(source, ranges)
  end

  @doc "The consistency path from the tree of `size_1` leaves to that of `size_2`."
  @spec consistency(source(), integer(), integer()) :: {:ok, [<<_::256>>]} | {:error, atom()}
  def consistency(source, size_1, size_2) do
    with :ok <- servable(source, size_2),
         {:ok, ranges} <- consistency_ranges(size_1, size_2),
         do: path(source, ranges)
  end

  defp path(source, ranges),
    do: fetching(source, fn source -> Enum.map(ranges, &range(source, &1)) end)

  @doc "The ranges of an inclusion proof, or why there is none."
  @spec inclusion_ranges(integer(), integer()) ::
          {:ok, [Shape.range()]} | {:error, :index_out_of_range | :size_out_of_range}
  def inclusion_ranges(index, size) when Shape.inclusion?(index, size),
    do: {:ok, Shape.inclusion_ranges(index, size)}

  def inclusion_ranges(_index, size) when Shape.uint64?(size), do: {:error, :index_out_of_range}
  def inclusion_ranges(_index, _size), do: {:error, :size_out_of_range}

  @doc "The ranges of a consistency proof, or why there is none."
  @spec consistency_ranges(integer(), integer()) ::
          {:ok, [Shape.range()]} | {:error, :size_out_of_range}
  def consistency_ranges(size_1, size_2) when Shape.consistency?(size_1, size_2),
    do: {:ok, Shape.consistency_ranges(size_1, size_2)}

  def consistency_ranges(_size_1, _size_2), do: {:error, :size_out_of_range}

  @doc "The range a root covers: none for the empty tree."
  @spec root_ranges(integer()) :: {:ok, [Shape.range()]} | {:error, :size_out_of_range}
  def root_ranges(0), do: {:ok, []}
  def root_ranges(size) when Shape.uint64?(size), do: {:ok, [{0, size}]}
  def root_ranges(_size), do: {:error, :size_out_of_range}

  # A size the source can serve: at most its own for a tree, any 64-bit size for a
  # function (whose own bounds the range checks enforce).
  defp servable({:tree, %{size: max}}, size) when size > max, do: {:error, :size_out_of_range}
  defp servable(_source, _size), do: :ok

  # The hash of one range a proof names.
  defp range({:tree, %{size: size} = tree}, {_a, size} = range), do: Tree.right_edge(tree, range)
  defp range(source, range), do: fold(source, Shape.subtrees(range))

  # The subtrees come right to left, from the lowest level up: each next one is the left
  # child of the node over all the ones before it.
  defp fold(source, [first | rest]) do
    Enum.reduce(rest, fetch(source, first), fn left, right ->
      Hash.node(fetch(source, left), right)
    end)
  end

  defp fetch({:tree, tree}, subtree), do: Tree.subtree(tree, subtree)

  defp fetch({:fun, fun, tag}, subtree) do
    case fun.(subtree) do
      hash when Hash.hash?(hash) -> hash
      _not_a_hash -> throw({tag, :invalid_subtree_hash})
    end
  end

  # Runs a computation over the source. A function source is given a tag of its own,
  # which no function it calls can throw, so only its own refusal is caught.
  defp fetching({:fun, fun}, compute) do
    tag = make_ref()

    try do
      {:ok, compute.({:fun, fun, tag})}
    catch
      {^tag, reason} -> {:error, reason}
    end
  end

  defp fetching(tree, compute), do: {:ok, compute.(tree)}
end
