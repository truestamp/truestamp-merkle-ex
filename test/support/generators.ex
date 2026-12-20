# Copyright (c) 2025-2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Merkle.Generators do
  @moduledoc false

  # StreamData generators the property tests share.

  import Bitwise
  import StreamData

  alias Truestamp.Merkle.TestHelpers

  # Where the arithmetic turns: 0, every 2^k - 1, 2^k and 2^k + 1, and 2^64 - 1.
  @edges [0 | TestHelpers.edge_sizes()]

  # Leaf data: any binary, the empty one included.
  def leaf_data, do: binary(max_length: 80)

  # A list of leaf data, `min` to `max` leaves.
  def leaves(max \\ 70, min \\ 1), do: list_of(leaf_data(), min_length: min, max_length: max)

  # A 32-byte hash.
  def hash, do: binary(length: 32)

  # A near miss of a 32-byte hash, which no node, leaf hash or root may be.
  def hash_like, do: bind(hash(), &near_miss/1)

  # A near miss of `hash` itself: 31 or 33 bytes, 255 or 257 bits, its hex or base64 text,
  # or its bytes as a charlist.
  def near_miss(<<first_255::bitstring-size(255), _last::1>> = hash) do
    member_of([
      binary_part(hash, 0, 31),
      hash <> <<0>>,
      first_255,
      <<hash::binary, 0::1>>,
      Base.encode16(hash, case: :lower),
      Base.encode64(hash),
      :binary.bin_to_list(hash)
    ])
  end

  # A tree size or index anywhere in the 64-bit range, biased to the edges, small values,
  # and uniform 64-bit values.
  def uint64 do
    frequency([
      {3, member_of(@edges)},
      {3, integer(0..300)},
      {2, map(binary(length: 8), fn <<x::64>> -> x end)}
    ])
  end

  # An index below `size` (at least 1): the first leaf, the last two, the middle, a power
  # of two, or anywhere.
  def index_for(size) do
    ends = for index <- [0, size - 1, size - 2, div(size, 2)], index >= 0, do: index
    powers = for k <- 0..63, 1 <<< k < size, do: 1 <<< k
    places = for list <- [ends, powers], list != [], do: member_of(list)
    one_of([map(uint64(), &rem(&1, size)) | places])
  end

  # An old size for the new size `n` (at least 1): 1, n, n - 1, a power of two or one less,
  # or anywhere from 1 to n.
  def old_size_for(n) do
    ends = for m <- [1, n, n - 1], m >= 1, do: m
    powers = for k <- 0..63, m <- [1 <<< k, (1 <<< k) - 1], m >= 1 and m <= n, do: m
    one_of([member_of(ends), member_of(powers), map(uint64(), &(rem(&1, n) + 1))])
  end

  # A tree head's size for a proof that states `size`: that size, one either side of it,
  # or any 64-bit size; any 64-bit size where the proof's is not an integer.
  def head_size_for(size) when is_integer(size),
    do: one_of([constant(size), member_of([size - 1, size + 1]), uint64()])

  def head_size_for(_not_an_integer), do: uint64()

  # A :max_path_length for a proof whose sizes fix `length` nodes: the default `ceiling`,
  # one node short, exactly enough, or anything up to the ceiling.
  def cap_for(length, ceiling),
    do: one_of([constant(ceiling), member_of([max(length - 1, 0), length]), integer(0..ceiling)])

  # A tree head, or a near miss of it: its size one either side, a bit of its root
  # flipped, or a root of 31 or 33 bytes.
  def near_head({size, root}) do
    frequency([
      {3, constant({size, root})},
      {1, map(member_of([-1, 1]), &{size + &1, root})},
      {1, map(integer(0..255), &{size, TestHelpers.flip(root, &1)})},
      {1, member_of([{size, binary_part(root, 0, 31)}, {size, root <> <<0>>}])}
    ])
  end

  # A proof, unchanged or with one change, named: a bit of a node flipped, the first or
  # last node dropped, a node added, two nodes swapped, a node replaced by a near miss of
  # itself, an index or a size one either side, other keys added, or the proof as a
  # struct. `path_key` names its path and `numbers` its index and sizes.
  def mutated(proof, path_key, numbers) do
    path = Map.fetch!(proof, path_key)
    put = &Map.put(proof, path_key, &1)

    changes = [
      {4, constant({:none, proof})},
      {1,
       map(tuple({integer(0..length(path)), hash()}), fn {i, node} ->
         {:add, put.(List.insert_at(path, i, node))}
       end)},
      {1,
       map(tuple({member_of(numbers), member_of([-1, 1])}), fn {key, delta} ->
         {key, Map.update!(proof, key, &(&1 + delta))}
       end)},
      {1, constant({:extra_keys, Map.merge(proof, %{:note => "x", "tree_size" => 0})})},
      {1, constant({:struct, TestHelpers.as_struct(proof)})}
    ]

    frequency(changes ++ node_changes(path, put))
  end

  defp node_changes([], _put), do: []

  defp node_changes(path, put) do
    at = integer(0..(length(path) - 1))

    [
      {1,
       map(tuple({at, integer(0..255)}), fn {i, bit} ->
         {:flip, put.(List.update_at(path, i, &TestHelpers.flip(&1, bit)))}
       end)},
      {1, constant({:drop_first, put.(tl(path))})},
      {1, constant({:drop_last, put.(Enum.drop(path, -1))})},
      {1, map(tuple({at, at}), fn {i, j} -> {:swap, put.(swap(path, i, j))} end)},
      {1,
       bind(at, fn i ->
         map(near_miss(Enum.at(path, i)), &{:near_miss, put.(List.replace_at(path, i, &1))})
       end)}
    ]
  end

  defp swap(list, i, j),
    do: list |> List.replace_at(i, Enum.at(list, j)) |> List.replace_at(j, Enum.at(list, i))

  # Any term a stranger might send where a proof, a hash, a leaf or a size belongs. Mostly
  # plain values: integers, those just outside 64 bits and far past them, floats, -0.0
  # among them, binaries, bitstrings, atoms, a function, a pid and a reference. Then
  # containers: lists of binaries, nested and improper lists, near misses of
  # {:leaf_hash, hash}, tuples, maps with atom keys, with a proof's keys as strings, with
  # a proof's keys and others, or with more than 32 keys, and a struct.
  def junk, do: frequency([{4, scalar()}, {1, container()}])

  defp scalar do
    one_of([
      integer(),
      member_of([-1, 1 <<< 64, (1 <<< 64) + 1, -(1 <<< 64), 1 <<< 65, -(1 <<< 65)]),
      map(positive_integer(), &((1 <<< 65) + &1)),
      member_of([0.0, -0.0, 1.0, 3.0, 1.0e300]),
      binary(max_length: 70),
      bitstring(max_length: 300),
      atom(:alphanumeric),
      member_of([nil, true, &Function.identity/1, self(), make_ref()])
    ])
  end

  defp container do
    proof_keys = ~w(leaf_index tree_size inclusion_path tree_size_1 tree_size_2 consistency_path)

    one_of([
      list_of(binary(max_length: 40), max_length: 4),
      list_of(list_of(binary(max_length: 32), max_length: 3), max_length: 3),
      map(binary(length: 32), &improper/1),
      map(binary(max_length: 40), &{:leaf_hash, &1}),
      tuple({atom(:alphanumeric), integer()}),
      map_of(atom(:alphanumeric), integer(), max_length: 3),
      map_of(member_of(proof_keys), uint64(), max_length: 3),
      fixed_map(%{
        leaf_index: uint64(),
        tree_size: uint64(),
        inclusion_path: list_of(hash(), max_length: 2),
        tree_size_1: uint64(),
        tree_size_2: uint64(),
        consistency_path: list_of(hash(), max_length: 2),
        note: binary(max_length: 8)
      }),
      map(integer(33..40), &Map.new(1..&1, fn key -> {key, key} end)),
      constant(%URI{})
    ])
  end

  # A list that ends in an atom, not [], made on purpose.
  @dialyzer {:no_improper_lists, improper: 1}
  defp improper(hash), do: [hash | :tail]
end
