# Copyright (c) 2025-2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Merkle.TreeTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  import Truestamp.Merkle.TestHelpers

  require Truestamp.Merkle.Hash
  require Truestamp.Merkle.Shape

  alias Truestamp.Merkle
  alias Truestamp.Merkle.{Generators, Hash, RFC9162, Shape}

  @max max_size()

  describe "the RFC 9162 tree" do
    test "every size from 0 to 300 has the root the RFC defines" do
      all = RFC9162.leaves(300)

      for n <- 0..300 do
        leaves = Enum.take(all, n)
        tree = Merkle.new(leaves)
        assert root_of(tree) == RFC9162.mth(leaves), "n=#{n}"
        assert Merkle.size(tree) == n
      end
    end

    test "a tree of 65,537 leaves has the RFC's root and paths" do
      leaves = for i <- 0..65_536, do: <<i::32>>
      tree = Merkle.new(leaves)
      rfc = RFC9162.tree(leaves)
      assert root_of(tree) == RFC9162.root(rfc, 65_537)

      for m <- [0, 1, 32_768, 65_535, 65_536] do
        assert {:ok, %{inclusion_path: path}} = Merkle.inclusion_proof(tree, m)
        assert path == RFC9162.inclusion_path(rfc, m, 65_537)
      end
    end

    test "the empty tree's root is SHA-256 of no bytes" do
      assert root_of(Merkle.new([])) == :crypto.hash(:sha256, "")
      assert root_of(Merkle.from_leaf_hashes([])) == Merkle.empty_root()
      assert Merkle.size(Merkle.new([])) == 0
    end

    test "a one-leaf tree's root is its leaf hash, SHA-256(0x00 || data)" do
      assert root_of(Merkle.new(["a"])) == :crypto.hash(:sha256, <<0, ?a>>)
      assert root_of(Merkle.new([""])) == :crypto.hash(:sha256, <<0>>)
    end

    test "three leaves: the third is carried up and pairs with the first two's node" do
      [a, b, c] = Enum.map(["a", "b", "c"], &Merkle.leaf_hash/1)
      expected = Merkle.node_hash(Merkle.node_hash(a, b), c)
      assert root_of(Merkle.new(["a", "b", "c"])) == expected
    end

    test "leaves stay in index order: the library never sorts" do
      assert root_of(Merkle.new(["b", "a"])) != root_of(Merkle.new(["a", "b"]))

      assert root_of(Merkle.new(["b", "a"])) ==
               Merkle.node_hash(Merkle.leaf_hash("b"), Merkle.leaf_hash("a"))
    end

    test "repeated leaves are leaves like any other" do
      tree = Merkle.new(["a", "a", "a"])
      assert Merkle.size(tree) == 3

      for m <- 0..2 do
        {:ok, proof} = Merkle.inclusion_proof(tree, m)
        assert Merkle.verify_inclusion("a", proof, Merkle.tree_head(tree))
      end
    end

    test "leaf data of any length, from empty to 64 KiB" do
      for size <- [0, 1, 31, 32, 33, 63, 64, 65, 4_096, 65_535, 65_536] do
        data = :binary.copy(<<7>>, size)
        assert root_of(Merkle.new([data])) == :crypto.hash(:sha256, [<<0>>, data])
      end
    end

    property "from_leaf_hashes/1 over the leaf hashes builds the tree new/1 builds" do
      check all(leaves <- Generators.leaves()) do
        hashes = Enum.map(leaves, &Merkle.leaf_hash/1)
        assert root_of(Merkle.from_leaf_hashes(hashes)) == root_of(Merkle.new(leaves))
      end
    end
  end

  describe "root/2" do
    test "gives the root of every prefix of a tree, from the tree and from a function" do
      leaves = RFC9162.leaves(130)
      tree = Merkle.new(leaves)
      source = recording_source(leaves)

      for size <- 0..130 do
        expected = {:ok, RFC9162.mth(Enum.take(leaves, size))}
        assert Merkle.root(tree, size) == expected, "size=#{size}"
        assert Merkle.root(source, size) == expected, "size=#{size}"

        # A function source is asked for exactly the subtrees root_subtrees/1 lists.
        assert {:ok, asked()} == Merkle.root_subtrees(size), "size=#{size}"
      end
    end

    test "lists the subtrees it reads: right to left, none for the empty tree" do
      assert Merkle.root_subtrees(0) == {:ok, []}
      assert Merkle.root_subtrees(1) == {:ok, [{0, 0}]}
      assert Merkle.root_subtrees(8) == {:ok, [{3, 0}]}
      assert Merkle.root_subtrees(13) == {:ok, [{0, 12}, {2, 2}, {3, 0}]}
      assert {:ok, subtrees} = Merkle.root_subtrees(@max)
      assert length(subtrees) == 64
      assert Merkle.root_subtrees(@max + 1) == {:error, :size_out_of_range}
      assert Merkle.root_subtrees(-1) == {:error, :size_out_of_range}

      for bad <- ["1", 1.0, nil] do
        assert_raise FunctionClauseError, fn -> Merkle.root_subtrees(bad) end
      end
    end

    test "refuses sizes a source cannot serve" do
      tree = Merkle.new(["a", "b", "c"])
      source = fn _subtree -> h("x") end

      assert Merkle.root(tree, 4) == {:error, :size_out_of_range}
      assert Merkle.root(tree, -1) == {:error, :size_out_of_range}
      assert Merkle.root(source, @max + 1) == {:error, :size_out_of_range}
      assert {:ok, <<_::256>>} = Merkle.root(source, @max)
      assert Merkle.root(source, 0) == {:ok, Merkle.empty_root()}
      assert Merkle.root(fn _ -> :nope end, 3) == {:error, :invalid_subtree_hash}
      assert_raise RuntimeError, fn -> Merkle.root(fn _ -> raise "no tile" end, 3) end

      for bad <- ["3", 3.0, nil] do
        assert_raise FunctionClauseError, fn -> Merkle.root(tree, bad) end
      end
    end

    property "a function source that returns anything: a result only if it never returned a non-hash" do
      check all(
              returned <- one_of([Generators.hash(), Generators.junk()]),
              n <- integer(1..300),
              i <- integer(0..299),
              m <- integer(1..300),
              max_runs: 1_000
            ) do
        {i, m} = {rem(i, n), min(m, n)}
        source = fn _subtree -> returned end

        for {result, {:ok, read}} <- [
              {Merkle.root(source, n), Merkle.root_subtrees(n)},
              {Merkle.inclusion_proof(source, i, n), Merkle.inclusion_subtrees(i, n)},
              {Merkle.consistency_proof(source, m, n), Merkle.consistency_subtrees(m, n)}
            ] do
          if match?(<<_::256>>, returned) or read == [],
            do: assert({:ok, _} = result),
            else: assert(result == {:error, :invalid_subtree_hash})
        end
      end
    end

    test "raises for a source that is neither a tree nor a function of one argument" do
      for bad <- [nil, %{}, [h("a")], fn -> h("a") end, fn _a, _b -> h("a") end] do
        assert_raise FunctionClauseError, fn -> Merkle.root(bad, 1) end
        assert_raise FunctionClauseError, fn -> Merkle.inclusion_proof(bad, 0, 1) end
        assert_raise FunctionClauseError, fn -> Merkle.consistency_proof(bad, 1, 1) end
      end
    end
  end

  test "every subtree list is the RFC's: the subtrees of each range PATH and PROOF name" do
    for n <- 0..130 do
      assert Merkle.root_subtrees(n) == {:ok, RFC9162.subtrees({0, n})}, "n=#{n}"

      for m <- 0..(n - 1)//1 do
        expected = RFC9162.inclusion_subtrees(m, n)
        assert Merkle.inclusion_subtrees(m, n) == {:ok, expected}, "m=#{m} n=#{n}"
      end

      for m <- 1..n//1 do
        expected = RFC9162.consistency_subtrees(m, n)
        assert Merkle.consistency_subtrees(m, n) == {:ok, expected}, "m=#{m} n=#{n}"
      end
    end
  end

  describe "construction refuses" do
    test "leaf data that is not a proper list of binaries, naming the first bad element" do
      for bad <- ["abc", ["a" | "b"], %{}, nil] do
        assert_raise ArgumentError, ~r/leaf data must be a list/, fn -> Merkle.new(bad) end

        assert_raise ArgumentError, ~r/leaf hashes must be a list/, fn ->
          Merkle.from_leaf_hashes(bad)
        end
      end

      assert_raise ArgumentError, ~r/leaf data at index 2 must be a binary/, fn ->
        Merkle.new(["a", "b", :c, "d"])
      end

      assert_raise ArgumentError, ~r/at index 0/, fn -> Merkle.new([~c"a"]) end
      assert_raise ArgumentError, ~r/at index 0/, fn -> Merkle.new([<<1::1>>]) end
    end

    test "leaf hashes that are not 32-byte binaries" do
      assert_raise ArgumentError, ~r/leaf hashes at index 1 must be a 32-byte binary/, fn ->
        Merkle.from_leaf_hashes([h("a"), "short", h("c")])
      end

      assert_raise ArgumentError, ~r/at index 0/, fn ->
        Merkle.from_leaf_hashes([hex(h("a"))])
      end
    end

    test "size/1 and tree_head/1 take only a tree" do
      for bad <- [nil, %{size: 1, root: h("a")}, [h("a")]] do
        assert_raise FunctionClauseError, fn -> Merkle.size(bad) end
        assert_raise FunctionClauseError, fn -> Merkle.tree_head(bad) end
      end
    end

    test "a tree inspects as its size and root, not its levels" do
      tree = Merkle.new(RFC9162.leaves(1000))
      text = inspect(tree)

      assert text =~ "size: 1000"
      assert text =~ "root: "
      refute text =~ "levels"
    end
  end

  describe "hashing" do
    test "leaf_hash/1, node_hash/2 and empty_root/0 are RFC 9162's, with their prefixes" do
      assert Merkle.leaf_hash("") == :crypto.hash(:sha256, <<0>>)
      assert Merkle.node_hash(h("l"), h("r")) == :crypto.hash(:sha256, [<<1>>, h("l"), h("r")])
      assert Merkle.empty_root() == :crypto.hash(:sha256, "")

      assert hex(Merkle.empty_root()) ==
               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    end

    test "node_hash/2 takes only two 32-byte hashes, and leaf_hash/1 only a binary" do
      for {l, r} <- [{h("l"), "r"}, {nil, h("r")}, {hex(h("l")), h("r")}] do
        assert_raise FunctionClauseError, fn -> Merkle.node_hash(l, r) end
      end

      for bad <- [:a, ~c"a", nil, <<1::1>>] do
        assert_raise FunctionClauseError, fn -> Merkle.leaf_hash(bad) end
      end
    end
  end

  describe "the guards every check is built from" do
    # Hash.hash?/1 and the Shape guards decide what is a hash and which sizes have a proof
    # everywhere in the library.

    test "a hash is a binary of exactly 32 bytes" do
      for good <- [h("a"), :binary.copy(<<0>>, 32)], do: assert(Hash.hash?(good))

      for bad <- ["", binary_part(h("a"), 0, 31), h("a") <> <<0>>, nil, 32, [h("a")]],
          do: refute(Hash.hash?(bad))
    end

    test "sizes are 64-bit, an index is below its size, and an old size is above 0 and at most the new" do
      assert Shape.uint64?(0) and Shape.uint64?(@max)
      refute Shape.uint64?(-1) or Shape.uint64?(@max + 1) or Shape.uint64?(1.0)

      assert Shape.inclusion?(0, 1) and Shape.inclusion?(@max - 1, @max)
      refute Shape.inclusion?(0, 0) or Shape.inclusion?(3, 3) or Shape.inclusion?(-1, 3)
      refute Shape.inclusion?(0, @max + 1)

      assert Shape.consistency?(1, 1) and Shape.consistency?(3, 7) and
               Shape.consistency?(@max, @max)

      refute Shape.consistency?(0, 3) or Shape.consistency?(4, 3) or
               Shape.consistency?(1, @max + 1)
    end
  end
end
