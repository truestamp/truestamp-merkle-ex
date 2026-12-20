# Copyright (c) 2025-2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Merkle.CodecTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  import Truestamp.Merkle.TestHelpers

  alias Truestamp.Merkle
  alias Truestamp.Merkle.{Generators, RFC9162}

  # Bytes to cut a binary form's body from: up to 66 nodes and a part of one, no two
  # nodes alike. The decoders read only their count.
  @body for(i <- 0..(66 * 32 + 30), into: <<>>, do: <<rem(i, 251)>>)

  # A binary form's header, two 64-bit values in either order, and its body: the number
  # of nodes the header fixes, or one more or fewer, or that with a part of a node.
  defp binary_form(nodes_for) do
    gen all(
          a <- Generators.uint64(),
          b <- Generators.uint64(),
          {first, second} <- member_of([{a, b}, {b, a}]),
          change <- integer(-1..1),
          part <- integer(0..31)
        ) do
      nodes = nodes_for.(first, second)
      count = min(max(nodes + change, 0), 66)
      body = binary_part(@body, 0, count * 32 + if(change == 0, do: 0, else: part))
      {first, second, nodes, <<first::64, second::64, body::binary>>}
    end
  end

  describe "inclusion_proof_to_binary/1" do
    test "writes leaf_index and tree_size as unsigned 64-bit big-endian, then the nodes" do
      [a, b] = [h("a"), h("b")]
      proof = %{leaf_index: 0, tree_size: 3, inclusion_path: [a, b]}
      assert Merkle.inclusion_proof_to_binary(proof) == <<0::64, 3::64>> <> a <> b
    end

    test "writes 0.1.0's proof_to_binary/1 bytes: a proof v2 stored decodes the same" do
      # vectors/merkle.json at 0.1.0: key01's proof in the two-entry tree.
      stored =
        unhex(
          "00000000000000000000000000000002d78acbc356fa171ce40bb72ffa74cbde06c36aefc2678a9af18d3975581e969f"
        )

      node = unhex("d78acbc356fa171ce40bb72ffa74cbde06c36aefc2678a9af18d3975581e969f")
      proof = %{leaf_index: 0, tree_size: 2, inclusion_path: [node]}
      assert Merkle.inclusion_proof_from_binary(stored) == {:ok, proof}
      assert Merkle.inclusion_proof_to_binary(proof) == stored
    end

    test "round-trips every proof in trees of 1 to 130 leaves" do
      all = RFC9162.leaves(130)

      for n <- 1..130 do
        tree = Merkle.new(Enum.take(all, n))

        for m <- 0..(n - 1) do
          {:ok, proof} = Merkle.inclusion_proof(tree, m)
          binary = Merkle.inclusion_proof_to_binary(proof)
          assert byte_size(binary) == 16 + 32 * length(proof.inclusion_path)
          assert Merkle.inclusion_proof_from_binary(binary) == {:ok, proof}
        end
      end
    end

    test "raises for a proof that is not well formed, naming why" do
      for {bad, reason} <- [
            {%{leaf_index: 3, tree_size: 3, inclusion_path: []}, "index_out_of_range"},
            {%{leaf_index: 0, tree_size: 3, inclusion_path: [h("a")]}, "wrong_path_length"},
            {%{leaf_index: 0, tree_size: 2, inclusion_path: ["hex"]}, "invalid_node"},
            {%{leaf_index: -1, tree_size: 1, inclusion_path: []}, "invalid_proof"}
          ] do
        assert_raise ArgumentError, ~r/#{reason}/, fn -> Merkle.inclusion_proof_to_binary(bad) end
      end
    end

    test "raises FunctionClauseError for a term that is not an inclusion proof" do
      {:ok, proof} = Merkle.inclusion_proof(Merkle.new(["a", "b"]), 0)

      for bad <- [
            nil,
            {:ok, proof},
            %{leaf_index: 0, tree_size: 1, path: []},
            %{"leaf_index" => 0, "tree_size" => 1, "inclusion_path" => []},
            %{leaf_index: 0.0, tree_size: 1, inclusion_path: []},
            %{proof | inclusion_path: :nodes}
          ] do
        assert_raise FunctionClauseError, fn -> Merkle.inclusion_proof_to_binary(bad) end
      end
    end

    test "takes a struct carrying the proof's keys as the map it is" do
      {:ok, proof} = Merkle.inclusion_proof(Merkle.new(["a", "b", "c"]), 2)
      binary = Merkle.inclusion_proof_to_binary(proof)
      assert Merkle.inclusion_proof_to_binary(as_struct(proof)) == binary
    end
  end

  describe "inclusion_proof_from_binary/1 refuses, in order" do
    test "anything but a binary, then too few bytes for the sizes" do
      assert Merkle.inclusion_proof_from_binary(nil) == {:error, :invalid_binary}
      assert Merkle.inclusion_proof_from_binary(<<1::1>>) == {:error, :invalid_binary}
      assert Merkle.inclusion_proof_from_binary(<<>>) == {:error, :wrong_length}
      assert Merkle.inclusion_proof_from_binary(<<0::120>>) == {:error, :wrong_length}
    end

    test "an index not below the size, before the path's length" do
      assert Merkle.inclusion_proof_from_binary(<<0::64, 0::64>>) == {:error, :index_out_of_range}
      assert Merkle.inclusion_proof_from_binary(<<3::64, 3::64>>) == {:error, :index_out_of_range}
    end

    test "path bytes that are not exactly the nodes the index and size fix" do
      three = <<0::64, 3::64>> <> h("a") <> h("b")
      assert {:ok, _proof} = Merkle.inclusion_proof_from_binary(three)

      for bad <- [
            <<0::64, 3::64>> <> h("a"),
            three <> h("c"),
            three <> <<0>>,
            binary_part(three, 0, byte_size(three) - 1)
          ] do
        assert Merkle.inclusion_proof_from_binary(bad) == {:error, :wrong_length}
      end
    end

    property "at any 64-bit header, a form decodes exactly when canonical, and re-encodes the same" do
      nodes_for = fn index, size ->
        if index < size, do: RFC9162.inclusion_length(index, size), else: 0
      end

      check all({index, size, nodes, bytes} <- binary_form(nodes_for), max_runs: 2_000) do
        case Merkle.inclusion_proof_from_binary(bytes) do
          {:ok, proof} ->
            assert index < size and byte_size(bytes) == 16 + 32 * nodes
            assert Merkle.inclusion_proof_to_binary(proof) == bytes

          {:error, :index_out_of_range} ->
            assert index >= size

          {:error, :wrong_length} ->
            assert index < size and byte_size(bytes) != 16 + 32 * nodes
        end
      end
    end
  end

  describe "the consistency proof's binary form" do
    test "writes tree_size_1 and tree_size_2 as unsigned 64-bit big-endian, then the nodes" do
      proof = %{tree_size_1: 3, tree_size_2: 4, consistency_path: [h("a"), h("b"), h("c")]}
      binary = Merkle.consistency_proof_to_binary(proof)
      assert binary == <<3::64, 4::64>> <> h("a") <> h("b") <> h("c")
      assert Merkle.consistency_proof_from_binary(binary) == {:ok, proof}
    end

    test "round-trips every proof for 0 < m <= n <= 70" do
      tree = Merkle.new(RFC9162.leaves(70))

      for n <- 1..70, m <- 1..n do
        {:ok, proof} = Merkle.consistency_proof(tree, m, n)
        binary = Merkle.consistency_proof_to_binary(proof)
        assert byte_size(binary) == 16 + 32 * length(proof.consistency_path)
        assert Merkle.consistency_proof_from_binary(binary) == {:ok, proof}
      end
    end

    test "refuses, in order: not a binary, too short, sizes out of range, wrong length" do
      assert Merkle.consistency_proof_from_binary(:x) == {:error, :invalid_binary}
      assert Merkle.consistency_proof_from_binary(<<0::64>>) == {:error, :wrong_length}

      assert Merkle.consistency_proof_from_binary(<<0::64, 3::64>>) ==
               {:error, :size_out_of_range}

      assert Merkle.consistency_proof_from_binary(<<4::64, 3::64>>) ==
               {:error, :size_out_of_range}

      assert Merkle.consistency_proof_from_binary(<<3::64, 4::64>>) == {:error, :wrong_length}
      assert Merkle.consistency_proof_from_binary(<<3::64, 3::64, 0>>) == {:error, :wrong_length}
    end

    test "raises for a proof that is not well formed" do
      assert_raise ArgumentError, ~r/size_out_of_range/, fn ->
        Merkle.consistency_proof_to_binary(%{
          tree_size_1: 0,
          tree_size_2: 3,
          consistency_path: []
        })
      end

      assert_raise ArgumentError, ~r/wrong_path_length/, fn ->
        Merkle.consistency_proof_to_binary(%{
          tree_size_1: 3,
          tree_size_2: 3,
          consistency_path: [h("a")]
        })
      end

      {:ok, inclusion} = Merkle.inclusion_proof(Merkle.new(["a"]), 0)

      for bad <- [nil, inclusion, %{tree_size_1: 1, tree_size_2: "1", consistency_path: []}] do
        assert_raise FunctionClauseError, fn -> Merkle.consistency_proof_to_binary(bad) end
      end
    end

    test "takes a struct carrying the proof's keys as the map it is" do
      {:ok, proof} = Merkle.consistency_proof(Merkle.new(["a", "b", "c"]), 2, 3)
      binary = Merkle.consistency_proof_to_binary(proof)
      assert Merkle.consistency_proof_to_binary(as_struct(proof)) == binary
    end

    property "at any 64-bit header, a form decodes exactly when canonical, and re-encodes the same" do
      nodes_for = fn m, n ->
        if 0 < m and m <= n, do: RFC9162.consistency_length(m, n), else: 0
      end

      check all({m, n, nodes, bytes} <- binary_form(nodes_for), max_runs: 2_000) do
        valid? = 0 < m and m <= n

        case Merkle.consistency_proof_from_binary(bytes) do
          {:ok, proof} ->
            assert valid? and byte_size(bytes) == 16 + 32 * nodes
            assert Merkle.consistency_proof_to_binary(proof) == bytes

          {:error, :size_out_of_range} ->
            refute valid?

          {:error, :wrong_length} ->
            assert valid? and byte_size(bytes) != 16 + 32 * nodes
        end
      end
    end
  end
end
