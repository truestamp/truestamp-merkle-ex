# Copyright (c) 2025-2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Merkle.Codec do
  @moduledoc false

  # Each proof's binary form, for storage, and its form with text nodes:
  #
  #     inclusion     leaf_index::64 | tree_size::64   | each node's 32 bytes, bottom to top
  #     consistency   tree_size_1::64 | tree_size_2::64 | each node's 32 bytes, bottom to top
  #
  # Unsigned, big-endian. Fixed-width fields and a node count the sizes fix give each
  # proof exactly one encoding. The inclusion form is 0.1.0's proof_to_binary/1, byte for
  # byte: truestamp-v2 stores it.

  require Truestamp.Merkle.Shape

  alias Truestamp.Merkle.{Parse, Shape, Text}

  @doc "Encodes an inclusion proof. Raises `ArgumentError` for one that is not well formed."
  @spec inclusion_to_binary(term()) :: binary()
  def inclusion_to_binary(proof) do
    %{leaf_index: index, tree_size: size, inclusion_path: path} = inclusion!(proof)
    binary_form(index, size, path)
  end

  @doc "An inclusion proof with its nodes spelled in `encoding`. Raises like `inclusion_to_binary/1`."
  @spec inclusion_to_text(term(), :hex | :base64) :: Truestamp.Merkle.inclusion_proof_text()
  def inclusion_to_text(proof, encoding) do
    %{inclusion_path: path} = proof = inclusion!(proof)
    %{proof | inclusion_path: Enum.map(path, &Text.encode(&1, encoding))}
  end

  @doc "Decodes an inclusion proof's binary form, never raising."
  @spec inclusion_from_binary(term()) ::
          {:ok, Truestamp.Merkle.inclusion_proof()} | {:error, atom()}
  def inclusion_from_binary(<<index::64, size::64, path::binary>>)
      when Shape.inclusion?(index, size) do
    if byte_size(path) == Shape.inclusion_length(index, size) * 32,
      do: {:ok, %{leaf_index: index, tree_size: size, inclusion_path: nodes(path)}},
      else: {:error, :wrong_length}
  end

  def inclusion_from_binary(<<_sizes::binary-size(16), _path::binary>>),
    do: {:error, :index_out_of_range}

  def inclusion_from_binary(binary) when is_binary(binary), do: {:error, :wrong_length}
  def inclusion_from_binary(_not_a_binary), do: {:error, :invalid_binary}

  @doc "Encodes a consistency proof. Raises `ArgumentError` for one that is not well formed."
  @spec consistency_to_binary(term()) :: binary()
  def consistency_to_binary(proof) do
    %{tree_size_1: size_1, tree_size_2: size_2, consistency_path: path} = consistency!(proof)
    binary_form(size_1, size_2, path)
  end

  @doc "A consistency proof with its nodes spelled in `encoding`. Raises like `consistency_to_binary/1`."
  @spec consistency_to_text(term(), :hex | :base64) ::
          Truestamp.Merkle.consistency_proof_text()
  def consistency_to_text(proof, encoding) do
    %{consistency_path: path} = proof = consistency!(proof)
    %{proof | consistency_path: Enum.map(path, &Text.encode(&1, encoding))}
  end

  @doc "Decodes a consistency proof's binary form, never raising."
  @spec consistency_from_binary(term()) ::
          {:ok, Truestamp.Merkle.consistency_proof()} | {:error, atom()}
  def consistency_from_binary(<<size_1::64, size_2::64, path::binary>>)
      when Shape.consistency?(size_1, size_2) do
    if byte_size(path) == Shape.consistency_length(size_1, size_2) * 32,
      do: {:ok, %{tree_size_1: size_1, tree_size_2: size_2, consistency_path: nodes(path)}},
      else: {:error, :wrong_length}
  end

  def consistency_from_binary(<<_sizes::binary-size(16), _path::binary>>),
    do: {:error, :size_out_of_range}

  def consistency_from_binary(binary) when is_binary(binary), do: {:error, :wrong_length}
  def consistency_from_binary(_not_a_binary), do: {:error, :invalid_binary}

  # A proof to encode, checked as decoding would check it, keeping only its three keys.
  defp inclusion!(proof),
    do: checked!(Parse.inclusion(proof, :raw, Parse.max_inclusion()), "inclusion", proof)

  defp consistency!(proof),
    do: checked!(Parse.consistency(proof, :raw, Parse.max_consistency()), "consistency", proof)

  defp checked!({:ok, proof}, _kind, _input), do: proof

  defp checked!({:error, reason}, kind, input),
    do: raise(ArgumentError, "invalid #{kind} proof (#{reason}): #{inspect(input, limit: 10)}")

  defp binary_form(x, y, path), do: IO.iodata_to_binary([<<x::64, y::64>> | path])

  defp nodes(path), do: for(<<node::binary-size(32) <- path>>, do: node)
end
