# Copyright (c) 2025-2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Merkle.InclusionTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  import Truestamp.Merkle.TestHelpers

  alias Truestamp.Merkle
  alias Truestamp.Merkle.{Generators, RFC9162}

  @max max_size()
  @errors documented(:inclusion_error)

  # A function source for a real tree of up to 2^64 - 1 leaves, far past any tree in
  # memory: the oracle's periodic tree, whose leaf i is RFC9162.periodic_leaf(i).
  @periodic &RFC9162.periodic_subtree/1

  # A three-leaf tree and the last leaf's proof, for the refusal tests.
  setup_all do
    leaves = RFC9162.leaves(3)
    tree = Merkle.new(leaves)
    {:ok, proof} = Merkle.inclusion_proof(tree, 2)
    {3, root} = head = Merkle.tree_head(tree)
    %{root: root, head: head, leaf: List.last(leaves), proof: proof}
  end

  # A real proof, its leaf and its tree head: in a tree of up to 70 leaves, or in the
  # periodic tree at any 64-bit size, at an index where the arithmetic turns. The head is
  # the RFC's.
  defp real_proof do
    one_of([
      gen all(leaves <- Generators.leaves(), index <- integer(0..(length(leaves) - 1))) do
        {:ok, proof} = Merkle.inclusion_proof(Merkle.new(leaves), index)
        {Enum.at(leaves, index), proof, {length(leaves), RFC9162.mth(leaves)}}
      end,
      gen all(size <- Generators.uint64(), size > 0, index <- Generators.index_for(size)) do
        {:ok, proof} = Merkle.inclusion_proof(@periodic, index, size)
        head = {size, RFC9162.root(RFC9162.periodic_tree(), size)}
        {RFC9162.periodic_leaf(index), proof, head}
      end
    ])
  end

  describe "generation" do
    test "every proof in trees of 1 to 130 leaves is the RFC's audit path, from every source" do
      all = RFC9162.leaves(130)
      larger = Merkle.new(all)
      # The RFC's tree over all 130 leaves gives PATH(m, D[n]) for every n, and serves a
      # function source.
      rfc = RFC9162.tree(all)
      source = recording(&RFC9162.subtree_hash(rfc, &1))

      for n <- 1..130 do
        tree = Merkle.new(Enum.take(all, n))

        for m <- 0..(n - 1) do
          path = RFC9162.inclusion_path(rfc, m, n)
          expected = %{leaf_index: m, tree_size: n, inclusion_path: path}
          assert Merkle.inclusion_proof(tree, m) == {:ok, expected}, "n=#{n} m=#{m}"
          assert Merkle.inclusion_proof(tree, m, n) == {:ok, expected}
          # A larger tree serves every smaller size.
          assert Merkle.inclusion_proof(larger, m, n) == {:ok, expected}

          # A function source is asked for exactly the subtrees inclusion_subtrees/2
          # lists, in that order, and for nothing outside the tree's size.
          assert Merkle.inclusion_proof(source, m, n) == {:ok, expected}
          requests = asked()
          assert {:ok, requests} == Merkle.inclusion_subtrees(m, n), "n=#{n} m=#{m}"

          for {level, index} <- requests,
              do: assert((index + 1) * Bitwise.bsl(1, level) <= n)
        end
      end
    end

    test "a one-leaf tree's proof has an empty path" do
      tree = Merkle.new(["only"])

      assert Merkle.inclusion_proof(tree, 0) ==
               {:ok, %{leaf_index: 0, tree_size: 1, inclusion_path: []}}

      assert Merkle.inclusion_subtrees(0, 1) == {:ok, []}
    end

    test "refuses an index or a size out of range, and raises for anything but integers" do
      tree = Merkle.new(RFC9162.leaves(3))
      source = fn _subtree -> h("x") end

      assert Merkle.inclusion_proof(tree, 3) == {:error, :index_out_of_range}
      assert Merkle.inclusion_proof(tree, -1) == {:error, :index_out_of_range}
      assert Merkle.inclusion_proof(tree, 0, 4) == {:error, :size_out_of_range}
      assert Merkle.inclusion_proof(tree, 0, 0) == {:error, :index_out_of_range}
      assert Merkle.inclusion_proof(source, 0, @max + 1) == {:error, :size_out_of_range}
      assert Merkle.inclusion_proof(source, @max, @max) == {:error, :index_out_of_range}
      assert Merkle.inclusion_proof(source, @max + 1, @max) == {:error, :index_out_of_range}
      assert {:ok, %{inclusion_path: path}} = Merkle.inclusion_proof(source, 0, @max)
      assert length(path) == 64

      assert Merkle.inclusion_subtrees(3, 3) == {:error, :index_out_of_range}
      assert Merkle.inclusion_subtrees(0, @max + 1) == {:error, :size_out_of_range}

      # A size the source cannot serve is refused before the index is checked.
      assert Merkle.inclusion_proof(tree, 5, 4) == {:error, :size_out_of_range}
      assert Merkle.inclusion_proof(tree, -1, 4) == {:error, :size_out_of_range}
      assert Merkle.inclusion_proof(source, @max + 1, @max + 1) == {:error, :size_out_of_range}
      assert Merkle.inclusion_proof(source, -1, @max + 1) == {:error, :size_out_of_range}

      for {index, size} <- [{"0", 3}, {0, 3.0}, {nil, 3}, {"x", 5}] do
        assert_raise FunctionClauseError, fn -> Merkle.inclusion_proof(source, index, size) end
        assert_raise FunctionClauseError, fn -> Merkle.inclusion_subtrees(index, size) end
      end

      for bad <- [nil, "x", 2.0] do
        assert_raise FunctionClauseError, fn -> Merkle.inclusion_proof(tree, bad) end
      end

      for bad <- [nil, %{size: 3}, fn -> h("x") end, fn _, _ -> h("x") end] do
        assert_raise FunctionClauseError, fn -> Merkle.inclusion_proof(bad, 0, 3) end
      end
    end

    test "a function source that returns anything but 32 bytes is refused, not trusted" do
      for bad <- [nil, :x, "short", :binary.copy(<<0>>, 33), {:ok, h("x")}] do
        assert Merkle.inclusion_proof(fn _ -> bad end, 0, 3) == {:error, :invalid_subtree_hash}
      end
    end

    test "whatever a function source raises, throws or exits propagates" do
      assert_raise RuntimeError, "no tile", fn ->
        Merkle.inclusion_proof(fn _ -> raise "no tile" end, 0, 3)
      end

      assert catch_throw(Merkle.inclusion_proof(fn _ -> throw(:tile) end, 0, 3)) == :tile
      assert catch_exit(Merkle.inclusion_proof(fn _ -> exit(:tile) end, 0, 3)) == :tile
    end
  end

  describe "verification accepts" do
    test "every proof in trees of 1 to 130 leaves, from the data and from the leaf hash" do
      all = RFC9162.leaves(130)
      rfc = RFC9162.tree(all)

      for n <- 1..130 do
        root = RFC9162.root(rfc, n)

        for {leaf, m} <- Enum.with_index(Enum.take(all, n)) do
          proof = %{
            leaf_index: m,
            tree_size: n,
            inclusion_path: RFC9162.inclusion_path(rfc, m, n)
          }

          assert Merkle.root_from_inclusion_proof(leaf, proof) == {:ok, root}
          assert Merkle.verify_inclusion(leaf, proof, {n, root})

          leaf_hash = Merkle.leaf_hash(leaf)
          assert Merkle.root_from_inclusion_proof({:leaf_hash, leaf_hash}, proof) == {:ok, root}
          assert Merkle.verify_inclusion({:leaf_hash, leaf_hash}, proof, {n, root})
        end
      end
    end

    test "leaf data of any length, the empty binary included" do
      for leaves <- [
            [""],
            ["", ""],
            ["", "a", :binary.copy("x", 4096)],
            [:binary.copy(<<0>>, 64)]
          ] do
        tree = Merkle.new(leaves)

        for {leaf, m} <- Enum.with_index(leaves) do
          {:ok, proof} = Merkle.inclusion_proof(tree, m)
          assert Merkle.verify_inclusion(leaf, proof, Merkle.tree_head(tree))
        end
      end
    end

    test "the path length the RFC's loop accepts, and only that, for arbitrary nodes" do
      leaf_hash = h("d")
      nodes = for i <- 1..12, do: h("n#{i}")

      for size <- 1..70, index <- 0..(size - 1) do
        accepted =
          for len <- 0..12,
              RFC9162.walk(leaf_hash, index, size, Enum.take(nodes, len)) != :fail,
              do: len

        # The RFC's loop accepts exactly one length for each index and size.
        assert [len] = accepted

        for try <- 0..12 do
          proof = %{leaf_index: index, tree_size: size, inclusion_path: Enum.take(nodes, try)}
          result = Merkle.root_from_inclusion_proof({:leaf_hash, leaf_hash}, proof)

          if try == len do
            expected = RFC9162.walk(leaf_hash, index, size, Enum.take(nodes, len))
            assert result == {:ok, expected}, "size=#{size} index=#{index}"
          else
            assert result == {:error, :wrong_path_length},
                   "size=#{size} index=#{index} len=#{try}"
          end
        end
      end
    end

    test "the RFC's path length and root at the edges of the 64-bit size range" do
      nodes = for i <- 1..65, do: h("n#{i}")

      for size <- edge_sizes(),
          index <- Enum.uniq([0, 1, div(size, 2), size - 2, size - 1]),
          index >= 0 and index < size do
        len = RFC9162.inclusion_length(index, size)
        proof = %{leaf_index: index, tree_size: size, inclusion_path: Enum.take(nodes, len)}
        expected = RFC9162.walk(RFC9162.leaf_hash("d"), index, size, proof.inclusion_path)
        assert Merkle.root_from_inclusion_proof("d", proof) == {:ok, expected}

        # One node short or one node long is refused.
        for wrong <- [len - 1, len + 1], wrong >= 0 do
          wrong = %{proof | inclusion_path: Enum.take(nodes, wrong)}
          assert Merkle.root_from_inclusion_proof("d", wrong) == {:error, :wrong_path_length}
        end
      end
    end

    property "at any 64-bit index and size, a proof reads only its subtrees, is the RFC's, verifies and round-trips" do
      check all(size <- Generators.uint64(), size > 0, index <- Generators.index_for(size)) do
        rfc = RFC9162.periodic_tree()
        {:ok, proof} = Merkle.inclusion_proof(recording(@periodic), index, size)
        requests = asked()
        assert requests == RFC9162.inclusion_subtrees(index, size)
        assert {:ok, requests} == Merkle.inclusion_subtrees(index, size)
        assert proof.inclusion_path == RFC9162.inclusion_path(rfc, index, size)

        head = {size, RFC9162.root(rfc, size)}
        assert Merkle.verify_inclusion(RFC9162.periodic_leaf(index), proof, head)

        binary = Merkle.inclusion_proof_to_binary(proof)
        assert Merkle.inclusion_proof_from_binary(binary) == {:ok, proof}

        for encoding <- [:hex, :base64] do
          text = Merkle.encode_inclusion_proof(proof, encoding)
          assert Merkle.decode_inclusion_proof(text, encoding) == {:ok, proof}
        end
      end
    end
  end

  describe "verification refuses" do
    test "any altered proof, including changes that keep the path's length", ctx do
      %{leaf: leaf, proof: proof, head: head} = ctx
      [node] = proof.inclusion_path

      for altered <- [
            %{proof | inclusion_path: [h("other")]},
            %{proof | inclusion_path: [Merkle.leaf_hash(leaf)]},
            %{proof | inclusion_path: [:binary.copy(<<0>>, 32)]},
            %{proof | leaf_index: 0},
            %{proof | leaf_index: 1},
            %{proof | tree_size: 5},
            %{proof | inclusion_path: [node, node]},
            %{proof | inclusion_path: []}
          ] do
        refute Merkle.verify_inclusion(leaf, altered, head), inspect(altered)
      end

      refute Merkle.verify_inclusion(leaf <> "x", proof, head)
      refute Merkle.verify_inclusion({:leaf_hash, leaf}, proof, head)
    end

    test "a leaf that is neither a binary nor {:leaf_hash, <<32 bytes>>}", %{proof: proof} do
      for bad <- [nil, :x, 7, ~c"abc", {:leaf_hash, "short"}, {:leaf_hash, nil}, {:data, "x"}] do
        assert Merkle.root_from_inclusion_proof(bad, proof) == {:error, :invalid_leaf},
               inspect(bad)
      end
    end

    test "a proof that is not a proof", %{leaf: leaf} do
      for bad <- [
            nil,
            "proof",
            [],
            %{},
            %{leaf_index: 0, tree_size: 3},
            %{leaf_index: 0, tree_size: 3, path: []},
            %{"leaf_index" => 0, "tree_size" => 3, "inclusion_path" => []},
            %{leaf_index: -1, tree_size: 3, inclusion_path: []},
            %{leaf_index: 0, tree_size: @max + 1, inclusion_path: []},
            %{leaf_index: @max + 1, tree_size: @max, inclusion_path: []},
            %{leaf_index: "0", tree_size: 3, inclusion_path: []},
            %{leaf_index: 0, tree_size: 3.0, inclusion_path: []},
            %{leaf_index: 0, tree_size: 3, inclusion_path: "nodes"}
          ] do
        assert Merkle.root_from_inclusion_proof(leaf, bad) == {:error, :invalid_proof},
               inspect(bad)
      end
    end

    test "an index not below the size, a size of 0 included", %{leaf: leaf} do
      for {index, size} <- [{3, 3}, {9, 3}, {0, 0}, {@max, @max}] do
        proof = %{leaf_index: index, tree_size: size, inclusion_path: []}
        assert Merkle.root_from_inclusion_proof(leaf, proof) == {:error, :index_out_of_range}
      end
    end

    test "a path longer than :max_path_length, before the path is read", %{leaf: leaf} do
      proof = %{leaf_index: 0, tree_size: Bitwise.bsl(1, 33), inclusion_path: :not_read}

      assert Merkle.root_from_inclusion_proof(leaf, %{proof | inclusion_path: []},
               max_path_length: 32
             ) ==
               {:error, :path_too_long}

      proof = %{leaf_index: 0, tree_size: 7, inclusion_path: [h("a"), h("b"), h("c")]}

      assert Merkle.root_from_inclusion_proof(leaf, proof, max_path_length: 2) ==
               {:error, :path_too_long}

      assert {:ok, _root} = Merkle.root_from_inclusion_proof(leaf, proof, max_path_length: 3)
    end

    test "an improper list, whatever its length", %{leaf: leaf} do
      [a, b, c, d] = for label <- ~w(a b c d), do: h(label)

      for path <- [[a | b], [a, b | :tail], [a, b, c, d | :tail]] do
        proof = %{leaf_index: 0, tree_size: 3, inclusion_path: path}
        assert Merkle.root_from_inclusion_proof(leaf, proof) == {:error, :wrong_path_length}
      end
    end

    test "counting stops one node past the length, however long the path is", %{leaf: leaf} do
      proof = %{leaf_index: 0, tree_size: 3, inclusion_path: List.duplicate(:junk, 1_000_000)}
      {spent, result} = reductions(fn -> Merkle.root_from_inclusion_proof(leaf, proof) end)

      assert result == {:error, :wrong_path_length}
      # Counting the whole list would take about a million reductions.
      assert spent < 10_000
    end

    test "a node that is not a 32-byte binary", %{leaf: leaf, proof: proof} do
      [node] = proof.inclusion_path

      <<first_255::bitstring-size(255), _::1>> = node

      for bad <-
            [binary_part(node, 0, 31), node <> <<0>>, first_255, <<node::binary, 0::1>>] ++
              [hex(node), :binary.bin_to_list(node), "", :atom, 7, nil] do
        assert Merkle.root_from_inclusion_proof(leaf, %{proof | inclusion_path: [bad]}) ==
                 {:error, :invalid_node},
               inspect(bad)
      end
    end

    test "the checks run in order: leaf, proof, index, cap, length, nodes", %{leaf: leaf} do
      walk = &Merkle.root_from_inclusion_proof/3

      assert walk.(leaf, %{leaf_index: 2, tree_size: 3, inclusion_path: [:x]}, []) ==
               {:error, :invalid_node}

      assert walk.(nil, %{leaf_index: 9, tree_size: 3, inclusion_path: []}, []) ==
               {:error, :invalid_leaf}

      assert walk.(nil, :not_a_proof, []) == {:error, :invalid_leaf}

      assert walk.(leaf, %{leaf_index: 9, tree_size: 3, inclusion_path: :x}, []) ==
               {:error, :invalid_proof}

      assert walk.(leaf, %{leaf_index: 9, tree_size: 3, inclusion_path: [:x]}, []) ==
               {:error, :index_out_of_range}

      # Any path for this index, at this size, is about 40 nodes: over the cap.
      huge = Bitwise.bsl(1, 40) - 1

      assert walk.(leaf, %{leaf_index: huge, tree_size: huge, inclusion_path: []},
               max_path_length: 32
             ) ==
               {:error, :index_out_of_range}

      assert walk.(leaf, %{leaf_index: 0, tree_size: huge, inclusion_path: [:x]},
               max_path_length: 32
             ) ==
               {:error, :path_too_long}

      assert walk.(leaf, %{leaf_index: 0, tree_size: 3, inclusion_path: [:x]}, []) ==
               {:error, :wrong_path_length}
    end

    test "verify_inclusion/4 refuses a head's bad values, and raises for a head of the wrong types",
         ctx do
      %{leaf: leaf, proof: proof, root: root} = ctx
      assert Merkle.verify_inclusion(leaf, proof, {3, root})

      # The head is the caller's: a root that is not 32 bytes, or a size out of range, is
      # a value, refused like any other.
      for bad <-
            [{3, hex(root)}, {3, binary_part(root, 0, 31)}, {3, root <> <<0>>}] ++
              [{-1, root}, {@max + 1, root}] do
        refute Merkle.verify_inclusion(leaf, proof, bad), inspect(bad)
      end

      # One that is not a tuple of an integer and a binary is a programming error: a
      # bitstring that is not whole bytes is not a binary.
      for bad <-
            [root, nil, {root, 3}, {3.0, root}, {"3", root}, {3, nil}, {3, :root}] ++
              [{3, <<1::1>>}, {3, <<0::255>>}, {3, <<0::257>>}, {3, root, :extra}, [3, root]] do
        assert_raise FunctionClauseError, fn -> Merkle.verify_inclusion(leaf, proof, bad) end
      end
    end

    test "a struct carrying the proof's keys, as the map it is", ctx do
      %{leaf: leaf, proof: proof, root: root, head: head} = ctx
      stored = as_struct(proof)

      assert Merkle.root_from_inclusion_proof(leaf, stored) == {:ok, root}
      assert Merkle.verify_inclusion(leaf, stored, head)
      refute Merkle.verify_inclusion(leaf, %{stored | tree_size: 4}, head)
      refute Merkle.verify_inclusion(leaf, %{stored | inclusion_path: []}, head)
    end

    test "verify_inclusion/4 is false for any size but the tree head's", ctx do
      %{leaf: leaf, proof: proof, root: root} = ctx

      for size <- [0, 2, 4, 5, @max] do
        refute Merkle.verify_inclusion(leaf, proof, {size, root}), "size #{size}"
      end
    end

    property "for any 64-bit index and size, any cap and any path of hashes, the answer is the RFC's" do
      check all(
              size <- Generators.uint64(),
              index <-
                one_of([Generators.uint64(), map(Generators.uint64(), &rem(&1, max(size, 1)))]),
              leaf <- Generators.leaf_data(),
              change <- integer(-1..1),
              max <- integer(0..64),
              max_runs: 2_000
            ) do
        nodes = if index < size, do: RFC9162.inclusion_length(index, size), else: 0
        path = for i <- 1..max(nodes + change, 0)//1, do: h("node #{i}")
        proof = %{leaf_index: index, tree_size: size, inclusion_path: path}
        result = Merkle.root_from_inclusion_proof(leaf, proof, max_path_length: max)

        cond do
          index >= size -> assert result == {:error, :index_out_of_range}
          nodes > max -> assert result == {:error, :path_too_long}
          length(path) != nodes -> assert result == {:error, :wrong_path_length}
          true -> assert result == {:ok, RFC9162.walk(Merkle.leaf_hash(leaf), index, size, path)}
        end
      end
    end

    property "never raises on anything a stranger sends, and refuses only for a documented reason" do
      # The leaf and the proof are a stranger's; the tree head is the caller's, so it has a
      # head's types here (the tests above pin what any other raises) and any values.
      check all(
              leaf <-
                one_of([
                  Generators.leaf_data(),
                  map(Generators.hash(), &{:leaf_hash, &1}),
                  Generators.junk()
                ]),
              index <- one_of([Generators.uint64(), Generators.junk()]),
              size <- one_of([Generators.uint64(), Generators.junk()]),
              path <-
                one_of([
                  list_of(Generators.hash(), max_length: 66),
                  list_of(Generators.junk(), max_length: 3),
                  Generators.junk()
                ]),
              head_size <- Generators.head_size_for(size),
              root <- one_of([Generators.hash(), binary(max_length: 40)]),
              max_runs: 2_000
            ) do
        proof = %{leaf_index: index, tree_size: size, inclusion_path: path}
        head = {head_size, root}
        expected = rfc_inclusion_root(leaf, proof, 64)

        case Merkle.root_from_inclusion_proof(leaf, proof) do
          {:ok, reached} -> assert expected == {:ok, reached}
          {:error, reason} -> assert expected == :refused and reason in @errors
        end

        assert Merkle.verify_inclusion(leaf, proof, head) == rfc_included?(leaf, proof, head, 64)
      end
    end

    property "a real proof, changed or not, against its tree head or a near miss: the RFC's answer" do
      check all(
              {real_leaf, real, head} <- real_proof(),
              leaf <-
                frequency([
                  {3, constant(real_leaf)},
                  {2, constant({:leaf_hash, RFC9162.leaf_hash(real_leaf)})},
                  {1, Generators.leaf_data()},
                  {1, map(Generators.hash_like(), &{:leaf_hash, &1})}
                ]),
              {_change, proof} <-
                Generators.mutated(real, :inclusion_path, [:leaf_index, :tree_size]),
              against <- Generators.near_head(head),
              cap <- Generators.cap_for(length(real.inclusion_path), 64),
              max_runs: 1_000
            ) do
        assert Merkle.verify_inclusion(real_leaf, real, head)

        opts = [max_path_length: cap]
        expected = rfc_inclusion_root(leaf, proof, cap)

        case Merkle.root_from_inclusion_proof(leaf, proof, opts) do
          {:ok, reached} -> assert expected == {:ok, reached}
          {:error, reason} -> assert expected == :refused and reason in @errors
        end

        assert Merkle.verify_inclusion(leaf, proof, against, opts) ==
                 rfc_included?(leaf, proof, against, cap)
      end
    end
  end

  describe "the tree size" do
    # RFC 9162's design, not a defect: a root does not reveal its tree's size, so a proof
    # can reach it at another size. verify_inclusion/4 takes the size with the root, from a
    # tree head, and refuses every other.

    test "is not bound by the root: a size-3 proof claiming size 4 still reaches the size-3 root" do
      leaves = RFC9162.leaves(3)
      tree = Merkle.new(leaves)
      root = root_of(tree)
      {:ok, proof} = Merkle.inclusion_proof(tree, 0)

      assert Merkle.root_from_inclusion_proof(hd(leaves), %{proof | tree_size: 4}) == {:ok, root}
      refute Merkle.root_from_inclusion_proof(hd(leaves), %{proof | tree_size: 5}) == {:ok, root}

      # The tree head's size settles it.
      refute Merkle.verify_inclusion(hd(leaves), %{proof | tree_size: 4}, {3, root})
      assert Merkle.verify_inclusion(hd(leaves), %{proof | tree_size: 4}, {4, root})
    end

    test "and the index moves with it: the last of three also reaches the root as index 1 of two" do
      leaves = RFC9162.leaves(3)
      tree = Merkle.new(leaves)
      root = root_of(tree)
      {:ok, proof} = Merkle.inclusion_proof(tree, 2)
      moved = %{proof | leaf_index: 1, tree_size: 2}

      assert Merkle.root_from_inclusion_proof(List.last(leaves), moved) == {:ok, root}
      refute Merkle.verify_inclusion(List.last(leaves), moved, {3, root})
    end

    test "in trees of 1 to 300 leaves, 43,730 of 45,150 proofs verify with the size raised by one" do
      all = RFC9162.leaves(300)

      counts =
        for n <- 1..300, reduce: {0, 0} do
          {total, raised} ->
            leaves = Enum.take(all, n)
            tree = Merkle.new(leaves)
            root = root_of(tree)

            still =
              Enum.count(Enum.with_index(leaves), fn {leaf, m} ->
                {:ok, proof} = Merkle.inclusion_proof(tree, m)
                raised = %{proof | tree_size: n + 1}
                refute Merkle.verify_inclusion(leaf, raised, {n, root})
                Merkle.root_from_inclusion_proof(leaf, raised) == {:ok, root}
              end)

            {total + n, raised + still}
        end

      # The figure SECURITY.md quotes.
      assert counts == {45_150, 43_730}
    end

    test "given the true size, no other index verifies, in trees of 1 to 64 leaves" do
      all = RFC9162.leaves(64)

      for n <- 1..64 do
        leaves = Enum.take(all, n)
        tree = Merkle.new(leaves)
        head = Merkle.tree_head(tree)

        for {leaf, m} <- Enum.with_index(leaves), other <- 0..(n - 1), other != m do
          {:ok, proof} = Merkle.inclusion_proof(tree, m)

          refute Merkle.verify_inclusion(leaf, %{proof | leaf_index: other}, head),
                 "n=#{n} m=#{m} other=#{other}"
        end
      end
    end
  end

  describe "options" do
    test ":max_path_length is an integer from 0 to 64, and nothing else is accepted", ctx do
      %{leaf: leaf, proof: proof, head: head} = ctx

      for bad <- [
            [max_path_length: 65],
            [max_path_length: -1],
            [max_path_length: nil],
            [max_path_length: "32"],
            [max_path_length: 32.0],
            [max_steps: 32],
            [encoding: :hex],
            [max_path_length: 3, max_path_length: 99]
          ] do
        assert_raise ArgumentError, fn -> Merkle.root_from_inclusion_proof(leaf, proof, bad) end
        assert_raise ArgumentError, fn -> Merkle.verify_inclusion(leaf, proof, head, bad) end
      end

      for bad <- [%{max_path_length: 3}, nil, "opts", [{:max_path_length, 3} | :tail], [:a]] do
        assert_raise ArgumentError, ~r/options must be a keyword list/, fn ->
          Merkle.root_from_inclusion_proof(leaf, proof, bad)
        end
      end

      # Options are checked even when the input is refused anyway.
      assert_raise ArgumentError, fn ->
        Merkle.verify_inclusion(nil, nil, {0, ""}, max_path_length: 99)
      end
    end

    test "verify_inclusion/4 applies :max_path_length: a proof of n nodes fails under a cap of n - 1" do
      leaves = RFC9162.leaves(7)
      tree = Merkle.new(leaves)
      {:ok, proof} = Merkle.inclusion_proof(tree, 0)
      n = length(proof.inclusion_path)
      assert n == 3

      refute Merkle.verify_inclusion(hd(leaves), proof, Merkle.tree_head(tree),
               max_path_length: n - 1
             )

      assert Merkle.verify_inclusion(hd(leaves), proof, Merkle.tree_head(tree),
               max_path_length: n
             )
    end
  end
end
