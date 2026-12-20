# Copyright (c) 2025-2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Merkle.Parse do
  @moduledoc false

  # Every proof map comes through here, whatever reads it next: verification, the binary
  # and text encoders, and Truestamp.Merkle.decode_*_proof/3. The checks run in the order the public
  # docs give, and the path's length is checked before any node is read, so a proof's
  # hashing and decoding are bounded by the length its sizes fix, whatever its path holds.

  require Truestamp.Merkle.Shape

  alias Truestamp.Merkle.{Shape, Text}

  @max_inclusion 64
  @max_consistency 65

  @doc "The longest inclusion path any tree size allows, and the default cap: 64."
  @spec max_inclusion() :: 64
  def max_inclusion, do: @max_inclusion

  @doc "The longest consistency path any two tree sizes allow, and the default cap: 65."
  @spec max_consistency() :: 65
  def max_consistency, do: @max_consistency

  @doc """
  An inclusion proof's index, size and nodes, checked in order: its shape, the index
  below the size, the length its index and size fix against `max`, the path's length,
  then each node in `encoding`.
  """
  @spec inclusion(term(), Truestamp.Merkle.encoding(), non_neg_integer()) ::
          {:ok, Truestamp.Merkle.inclusion_proof()} | {:error, atom()}
  def inclusion(%{leaf_index: index, tree_size: size, inclusion_path: path}, encoding, max)
      when Shape.inclusion?(index, size) and is_list(path) do
    with {:ok, nodes} <- path(path, Shape.inclusion_length(index, size), max, encoding),
         do: {:ok, %{leaf_index: index, tree_size: size, inclusion_path: nodes}}
  end

  def inclusion(%{leaf_index: index, tree_size: size, inclusion_path: path}, _encoding, _max)
      when Shape.uint64?(index) and Shape.uint64?(size) and is_list(path),
      do: {:error, :index_out_of_range}

  def inclusion(_not_a_proof, _encoding, _max), do: {:error, :invalid_proof}

  @doc """
  A consistency proof's sizes and nodes, checked in order: its shape, the sizes
  (`0 < tree_size_1 <= tree_size_2`), the length they fix against `max`, the path's
  length, then each node in `encoding`.
  """
  @spec consistency(term(), Truestamp.Merkle.encoding(), non_neg_integer()) ::
          {:ok, Truestamp.Merkle.consistency_proof()} | {:error, atom()}
  def consistency(
        %{tree_size_1: size_1, tree_size_2: size_2, consistency_path: path},
        encoding,
        max
      )
      when Shape.consistency?(size_1, size_2) and is_list(path) do
    with {:ok, nodes} <- path(path, Shape.consistency_length(size_1, size_2), max, encoding),
         do: {:ok, %{tree_size_1: size_1, tree_size_2: size_2, consistency_path: nodes}}
  end

  def consistency(%{tree_size_1: size_1, tree_size_2: size_2, consistency_path: path}, _, _)
      when Shape.uint64?(size_1) and Shape.uint64?(size_2) and is_list(path),
      do: {:error, :size_out_of_range}

  def consistency(_not_a_proof, _encoding, _max), do: {:error, :invalid_proof}

  defp path(path, length, max, encoding) do
    cond do
      length > max -> {:error, :path_too_long}
      not exact_length?(path, length) -> {:error, :wrong_path_length}
      encoding == :raw -> if hashes?(path), do: {:ok, path}, else: {:error, :invalid_node}
      true -> nodes(path, encoding, [])
    end
  end

  # Counts no further than one node past the expected length, so an oversized path is
  # refused after reading one more element than it needed. An improper list is not a
  # path of any length.
  defp exact_length?([], 0), do: true
  defp exact_length?([_ | rest], n) when n > 0, do: exact_length?(rest, n - 1)
  defp exact_length?(_other, _n), do: false

  # A raw path is returned as it is once every node is 32 bytes; a text path is decoded.
  defp hashes?([<<_::256>> | rest]), do: hashes?(rest)
  defp hashes?(rest), do: rest == []

  defp nodes([], _encoding, acc), do: {:ok, Enum.reverse(acc)}

  defp nodes([text | rest], encoding, acc) do
    case Text.decode(text, encoding) do
      {:ok, hash} -> nodes(rest, encoding, [hash | acc])
      :error -> {:error, :invalid_node}
    end
  end

  @doc "An inclusion proof's `:max_path_length` option: 0 to 64, by default 64."
  @spec inclusion_cap!(term()) :: non_neg_integer()
  def inclusion_cap!(opts), do: max_path_length!(opts, @max_inclusion)

  @doc "A consistency proof's `:max_path_length` option: 0 to 65, by default 65."
  @spec consistency_cap!(term()) :: non_neg_integer()
  def consistency_cap!(opts), do: max_path_length!(opts, @max_consistency)

  # Raises ArgumentError for options that are not a keyword list, for any option but
  # :max_path_length, and for a cap outside 0..ceiling.
  defp max_path_length!(opts, ceiling) do
    if not Keyword.keyword?(opts) do
      raise ArgumentError, "options must be a keyword list, got: #{inspect(opts)}"
    end

    case Keyword.validate!(opts, max_path_length: ceiling)[:max_path_length] do
      max when is_integer(max) and max in 0..ceiling//1 ->
        max

      other ->
        raise ArgumentError,
              ":max_path_length must be an integer from 0 to #{ceiling}, got: #{inspect(other)}"
    end
  end
end
