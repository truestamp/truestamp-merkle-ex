# Copyright (c) 2025-2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Merkle.TestHelpers do
  @moduledoc false

  # Helpers the tests share. The RFC itself is in Truestamp.Merkle.RFC9162.

  import Bitwise

  alias Truestamp.Merkle.RFC9162

  @max 0xFFFF_FFFF_FFFF_FFFF

  @doc "The largest tree size, index or old size a proof may state: 2^64 - 1."
  def max_size, do: @max

  @doc "A 32-byte hash named by a label."
  def h(label), do: RFC9162.sha256(label)

  @doc "A tree's root alone, from its head."
  def root_of(tree), do: elem(Truestamp.Merkle.tree_head(tree), 1)

  @doc "Bytes as lowercase hex, as the fixtures spell them, and back."
  defdelegate hex(bytes), to: RFC9162
  defdelegate unhex(text), to: RFC9162

  @doc "A hash with one bit flipped, counting from the first byte's high bit."
  def flip(hash, bit) do
    <<before::bitstring-size(^bit), b::1, rest::bitstring>> = hash
    <<before::bitstring, 1 - b::1, rest::bitstring>>
  end

  @doc "Every power of two up to 2^63, one either side of each, and 2^64 - 1."
  def edge_sizes do
    for(k <- 0..63, delta <- [-1, 0, 1], do: (1 <<< k) + delta)
    |> Enum.concat([@max])
    |> Enum.filter(&(&1 >= 1 and &1 <= @max))
    |> Enum.uniq()
  end

  @doc """
  A function source that asks `source`, a function source, and records each subtree it is
  asked for in the calling process: `asked/0` returns them.
  """
  def recording(source) do
    fn subtree ->
      send(self(), {:asked, subtree})
      source.(subtree)
    end
  end

  @doc "A recording function source over a list of leaf data, built as the RFC's tree."
  def recording_source(leaves) do
    tree = RFC9162.tree(leaves)
    recording(&RFC9162.subtree_hash(tree, &1))
  end

  @doc "The subtrees a `recording/1` source was asked for since the last call, in order."
  def asked do
    receive do
      {:asked, subtree} -> [subtree | asked()]
    after
      0 -> []
    end
  end

  @doc """
  A proof as an application's own struct, with the proof's keys and one of its own. The
  library takes a struct as the map it is.
  """
  def as_struct(proof), do: struct!(__MODULE__.Proof, proof)

  @doc """
  The atoms a public error type of `Truestamp.Merkle` lists, read from its compiled
  typespec, so a test that checks a reason against it checks it against the docs.
  """
  def documented(type) do
    {:ok, types} = Code.Typespec.fetch_types(Truestamp.Merkle)
    specs = Map.new(types, fn {_kind, {name, spec, []}} -> {name, spec} end)
    specs |> Map.fetch!(type) |> atoms(specs) |> Enum.sort()
  end

  defp atoms({:atom, _, atom}, _specs), do: [atom]
  defp atoms({:type, _, :union, members}, specs), do: Enum.flat_map(members, &atoms(&1, specs))
  defp atoms({:user_type, _, name, []}, specs), do: atoms(Map.fetch!(specs, name), specs)

  @doc "The reductions `fun` takes in the calling process, with its result."
  def reductions(fun) do
    {:reductions, before} = Process.info(self(), :reductions)
    result = fun.()
    {:reductions, later} = Process.info(self(), :reductions)
    {later - before, result}
  end

  # ── The answers the library must give ─────────────────────────────────
  #
  # RFC 9162's own verification, from Truestamp.Merkle.RFC9162, run only on what the
  # library documents that it reads: a leaf's data or {:leaf_hash, <<32 bytes>>}; a map,
  # a struct included, whose index and sizes are integers from 0 to 2^64 - 1, with
  # leaf_index < tree_size or 0 < tree_size_1 <= tree_size_2, whose path is a list of
  # 32-byte nodes, and whose sizes fix a path no longer than the cap; a tree head whose
  # size is the proof's and whose root is 32 bytes. Nothing here calls the library.

  @doc """
  The root RFC 9162 section 2.1.3.2 reaches from `leaf` and an inclusion proof, as
  `{:ok, root}`, or `:refused` where `root_from_inclusion_proof/3` must refuse.
  """
  def rfc_inclusion_root(leaf, proof, cap) do
    with {:ok, leaf_hash} <- rfc_leaf_hash(leaf),
         %{leaf_index: index, tree_size: size, inclusion_path: path} <- proof,
         true <- uint64?(index) and uint64?(size) and index < size,
         true <- RFC9162.inclusion_length(index, size) <= cap and hashes?(path),
         <<_::256>> = root <- RFC9162.walk(leaf_hash, index, size, path) do
      {:ok, root}
    else
      _refused -> :refused
    end
  end

  @doc "Whether `verify_inclusion/4` must accept: RFC 9162's walk reaches the head's root, at its size."
  def rfc_included?(leaf, proof, {size, root}, cap),
    do: rfc_inclusion_root(leaf, proof, cap) == {:ok, root} and proof.tree_size == size

  @doc """
  The new root RFC 9162 section 2.1.4.2 reaches from `old_root` and a consistency proof,
  as `{:ok, root}`, or `:refused` where `root_from_consistency_proof/3` must refuse.
  """
  def rfc_consistency_root(old_root, proof, cap) do
    with <<_::256>> <- old_root,
         %{tree_size_1: size_1, tree_size_2: size_2, consistency_path: path} <- proof,
         true <- uint64?(size_1) and uint64?(size_2) and 0 < size_1 and size_1 <= size_2,
         true <- RFC9162.consistency_length(size_1, size_2) <= cap and hashes?(path),
         <<_::256>> = root <- RFC9162.consistency_root(size_1, size_2, old_root, path) do
      {:ok, root}
    else
      _refused -> :refused
    end
  end

  @doc "Whether `verify_consistency/4` must accept: RFC 9162 finds the proof consistent, at the heads' sizes."
  def rfc_consistent?({size_1, old_root}, proof, {size_2, new_root}, cap) do
    rfc_consistency_root(old_root, proof, cap) != :refused and
      proof.tree_size_1 == size_1 and proof.tree_size_2 == size_2 and
      RFC9162.consistent?(size_1, size_2, old_root, new_root, proof.consistency_path)
  end

  defp rfc_leaf_hash({:leaf_hash, <<_::256>> = leaf_hash}), do: {:ok, leaf_hash}
  defp rfc_leaf_hash(data) when is_binary(data), do: {:ok, RFC9162.leaf_hash(data)}
  defp rfc_leaf_hash(_neither), do: :refused

  defp uint64?(n), do: is_integer(n) and n >= 0 and n <= @max

  # A proper list of 32-byte binaries.
  defp hashes?([<<_::256>> | rest]), do: hashes?(rest)
  defp hashes?(rest), do: rest == []

  # ── Reading the JSON fixtures ─────────────────────────────────────────

  @doc """
  A fixture's value: a string is the bytes its lowercase hex spells, of whatever length;
  any other JSON value stands for itself. A string that is not hex fails the test.
  """
  def bytes(value) when is_binary(value), do: unhex(value)
  def bytes(value), do: value

  @doc "A fixture's subtree list, `[level, index]` pairs, as `{level, index}` tuples."
  def subtrees(pairs), do: Enum.map(pairs, fn [level, index] -> {level, index} end)

  @doc "Whether `reason`, an atom the library returned, is the name a fixture gives."
  def named?(reason, name) when is_atom(reason), do: Atom.to_string(reason) == name
end

defmodule Truestamp.Merkle.TestHelpers.Proof do
  @moduledoc false

  # An application's own struct for a proof of either kind, with a key of its own.
  defstruct [
    :leaf_index,
    :tree_size,
    :inclusion_path,
    :tree_size_1,
    :tree_size_2,
    :consistency_path,
    :note
  ]
end
