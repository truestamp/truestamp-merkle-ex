# Copyright (c) 2025-2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Merkle.ConsistencyTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  import Truestamp.Merkle.TestHelpers

  alias Truestamp.Merkle
  alias Truestamp.Merkle.{Generators, RFC9162}

  @max max_size()
  @errors documented(:consistency_error)

  # A function source for a real tree of up to 2^64 - 1 leaves, far past any tree in
  # memory: the oracle's periodic tree, whose leaf i is RFC9162.periodic_leaf(i).
  @periodic &RFC9162.periodic_subtree/1

  # A tree of seven leaves, and the proof from its first three.
  setup_all do
    leaves = RFC9162.leaves(7)
    tree = Merkle.new(leaves)
    {:ok, old_root} = Merkle.root(tree, 3)
    {:ok, proof} = Merkle.consistency_proof(tree, 3, 7)
    {7, new_root} = new_head = Merkle.tree_head(tree)

    %{
      old_root: old_root,
      new_root: new_root,
      old_head: {3, old_root},
      new_head: new_head,
      proof: proof
    }
  end

  # A real proof and its two tree heads: in a tree of up to 70 leaves, or in the periodic
  # tree between any 64-bit sizes, from an old size where the arithmetic turns. The heads
  # are the RFC's.
  defp real_proof do
    one_of([
      gen all(leaves <- Generators.leaves(), m <- Generators.old_size_for(length(leaves))) do
        n = length(leaves)
        {:ok, proof} = Merkle.consistency_proof(Merkle.new(leaves), m, n)
        rfc = RFC9162.tree(leaves)
        {{m, RFC9162.root(rfc, m)}, proof, {n, RFC9162.root(rfc, n)}}
      end,
      gen all(n <- Generators.uint64(), n > 0, m <- Generators.old_size_for(n)) do
        {:ok, proof} = Merkle.consistency_proof(@periodic, m, n)
        rfc = RFC9162.periodic_tree()
        {{m, RFC9162.root(rfc, m)}, proof, {n, RFC9162.root(rfc, n)}}
      end
    ])
  end

  describe "generation" do
    test "every proof for 0 < m <= n <= 70 is the RFC's PROOF(m, D[n]), from every source" do
      all = RFC9162.leaves(70)
      larger = Merkle.new(all)
      # The RFC's tree over all 70 leaves gives PROOF(m, D[n]) for every n, and serves a
      # function source.
      rfc = RFC9162.tree(all)
      source = recording(&RFC9162.subtree_hash(rfc, &1))

      for n <- 1..70 do
        tree = Merkle.new(Enum.take(all, n))

        for m <- 1..n do
          path = RFC9162.consistency_path(rfc, m, n)
          expected = %{tree_size_1: m, tree_size_2: n, consistency_path: path}
          assert Merkle.consistency_proof(tree, m, n) == {:ok, expected}, "m=#{m} n=#{n}"
          assert Merkle.consistency_proof(larger, m, n) == {:ok, expected}

          assert Merkle.consistency_proof(source, m, n) == {:ok, expected}
          requests = asked()
          assert {:ok, requests} == Merkle.consistency_subtrees(m, n), "m=#{m} n=#{n}"

          for {level, index} <- requests,
              do: assert((index + 1) * Bitwise.bsl(1, level) <= n)
        end
      end
    end

    test "equal sizes give an empty path" do
      tree = Merkle.new(RFC9162.leaves(5))

      for m <- 1..5 do
        assert Merkle.consistency_proof(tree, m, m) ==
                 {:ok, %{tree_size_1: m, tree_size_2: m, consistency_path: []}}
      end

      assert Merkle.consistency_subtrees(5, 5) == {:ok, []}
    end

    test "an old size that is a power of two leaves out the old root, which the verifier holds" do
      leaves = RFC9162.leaves(13)
      tree = Merkle.new(leaves)

      for m <- [1, 2, 4, 8] do
        {:ok, old_root} = Merkle.root(tree, m)
        {:ok, %{consistency_path: path}} = Merkle.consistency_proof(tree, m, 13)
        refute old_root in path
        assert length(path) == length(RFC9162.proof(m, leaves))
      end
    end

    test "refuses sizes out of range, size 0 included, and raises for anything but integers" do
      tree = Merkle.new(RFC9162.leaves(3))

      for {m, n} <- [{0, 3}, {0, 0}, {4, 3}, {-1, 3}, {2, 4}] do
        assert Merkle.consistency_proof(tree, m, n) == {:error, :size_out_of_range}, "#{m} #{n}"
      end

      assert Merkle.consistency_subtrees(0, 3) == {:error, :size_out_of_range}
      assert Merkle.consistency_subtrees(4, 3) == {:error, :size_out_of_range}
      assert Merkle.consistency_subtrees(1, @max + 1) == {:error, :size_out_of_range}
      assert Merkle.consistency_proof(@periodic, 1, @max + 1) == {:error, :size_out_of_range}

      for {m, n} <- [{"1", 3}, {1, nil}, {"1", 2}, {1.0, 3}] do
        assert_raise FunctionClauseError, fn -> Merkle.consistency_proof(tree, m, n) end
        assert_raise FunctionClauseError, fn -> Merkle.consistency_subtrees(m, n) end
      end

      for bad <- [:tree, nil, fn -> nil end] do
        assert_raise FunctionClauseError, fn -> Merkle.consistency_proof(bad, 1, 3) end
      end
    end

    test "a function source's refusal, and whatever it raises" do
      assert Merkle.consistency_proof(fn _ -> nil end, 3, 7) == {:error, :invalid_subtree_hash}
      assert_raise RuntimeError, fn -> Merkle.consistency_proof(fn _ -> raise "x" end, 3, 7) end

      # A throw that looks like the library's own is the source's, and propagates.
      forged = {Truestamp.Merkle.Prove, :whatever}
      assert catch_throw(Merkle.consistency_proof(fn _ -> throw(forged) end, 3, 7)) == forged
    end
  end

  test "the periodic source is a real tree: its roots are the RFC's for its leaves" do
    leaves = for i <- 0..199, do: RFC9162.periodic_leaf(i)

    for n <- 0..200 do
      assert Merkle.root(@periodic, n) == {:ok, RFC9162.mth(Enum.take(leaves, n))}, "n=#{n}"
    end
  end

  describe "verification accepts" do
    test "every proof for 0 < m <= n <= 70, as the RFC's verification does" do
      rfc = RFC9162.tree(RFC9162.leaves(70))

      for n <- 1..70 do
        new_root = RFC9162.root(rfc, n)

        for m <- 1..n do
          old_root = RFC9162.root(rfc, m)
          path = RFC9162.consistency_path(rfc, m, n)
          proof = %{tree_size_1: m, tree_size_2: n, consistency_path: path}

          assert RFC9162.consistent?(m, n, old_root, new_root, path)

          assert Merkle.root_from_consistency_proof(old_root, proof) == {:ok, new_root},
                 "m=#{m} n=#{n}"

          assert Merkle.verify_consistency({m, old_root}, proof, {n, new_root})
        end
      end
    end

    test "the path length the RFC's loop accepts, and only that, for arbitrary nodes" do
      old_root = h("old")
      nodes = for i <- 1..12, do: h("n#{i}")

      for n <- 2..70, m <- 1..(n - 1) do
        reached =
          for len <- 0..12,
              {:ok, fr, sr} <- [RFC9162.consistency_roots(m, n, old_root, Enum.take(nodes, len))],
              do: {len, fr, sr}

        # The RFC's loop accepts exactly one length for each pair of sizes.
        assert [{len, fr, sr}] = reached, "m=#{m} n=#{n}"

        for try <- 0..12 do
          proof = %{tree_size_1: m, tree_size_2: n, consistency_path: Enum.take(nodes, try)}

          # From the first root the RFC's loop reaches, the library reaches its second.
          expected = if try == len, do: {:ok, sr}, else: {:error, :wrong_path_length}

          assert Merkle.root_from_consistency_proof(fr, proof) == expected,
                 "m=#{m} n=#{n} len=#{try}"
        end
      end
    end

    test "the longest proof between 64-bit sizes: 65 nodes, from 2^63 - 1 to 2^64 - 1" do
      m = Bitwise.bsl(1, 63) - 1
      {:ok, old_root} = Merkle.root(@periodic, m)
      {:ok, new_root} = Merkle.root(@periodic, @max)
      {:ok, proof} = Merkle.consistency_proof(@periodic, m, @max)

      assert length(proof.consistency_path) == 65
      assert Merkle.verify_consistency({m, old_root}, proof, {@max, new_root})

      assert Merkle.root_from_consistency_proof(old_root, proof, max_path_length: 64) ==
               {:error, :path_too_long}

      # And its binary form, the longest there is: 16 + 65 * 32 bytes.
      binary = Merkle.consistency_proof_to_binary(proof)
      assert byte_size(binary) == 16 + 65 * 32
      assert Merkle.consistency_proof_from_binary(binary) == {:ok, proof}
    end

    test "proofs between sizes at the edges of the 64-bit range verify, as the RFC's loop does" do
      pairs = for m <- edge_sizes(), n <- [m, m + 1, 2 * m + 1, @max], n <= @max, do: {m, n}

      for {m, n} <- pairs do
        {:ok, old_root} = Merkle.root(@periodic, m)
        {:ok, new_root} = Merkle.root(@periodic, n)
        {:ok, %{consistency_path: path} = proof} = Merkle.consistency_proof(@periodic, m, n)
        assert Merkle.verify_consistency({m, old_root}, proof, {n, new_root}), "m=#{m} n=#{n}"
        assert RFC9162.consistent?(m, n, old_root, new_root, path)

        # One node short or one node long is refused.
        for wrong <- [[h("x") | path], Enum.drop(path, 1)], wrong != path do
          wrong = %{proof | consistency_path: wrong}

          assert Merkle.root_from_consistency_proof(old_root, wrong) ==
                   {:error, :wrong_path_length}
        end
      end
    end

    property "between any 64-bit sizes, a proof reads only its subtrees, verifies as the RFC's, and round-trips" do
      check all(n <- Generators.uint64(), n > 0, m <- Generators.old_size_for(n), max_runs: 500) do
        {:ok, old_root} = Merkle.root(@periodic, m)
        {:ok, new_root} = Merkle.root(@periodic, n)

        {:ok, proof} = Merkle.consistency_proof(recording(@periodic), m, n)
        requests = asked()
        assert requests == RFC9162.consistency_subtrees(m, n)
        assert {:ok, requests} == Merkle.consistency_subtrees(m, n)
        assert length(proof.consistency_path) == RFC9162.consistency_length(m, n)
        assert Merkle.verify_consistency({m, old_root}, proof, {n, new_root})
        assert RFC9162.consistent?(m, n, old_root, new_root, proof.consistency_path)

        binary = Merkle.consistency_proof_to_binary(proof)
        assert Merkle.consistency_proof_from_binary(binary) == {:ok, proof}

        for encoding <- [:hex, :base64] do
          text = Merkle.encode_consistency_proof(proof, encoding)
          assert Merkle.decode_consistency_proof(text, encoding) == {:ok, proof}
        end
      end
    end

    property "with either size of a real proof changed to anything, the answer is the RFC's" do
      check all(
              n <- Generators.uint64(),
              n > 0,
              m <- Generators.old_size_for(n),
              other_m <- Generators.uint64(),
              other_n <- Generators.uint64(),
              which <- member_of([:first, :second, :both]),
              max_runs: 1_000
            ) do
        {:ok, old_root} = Merkle.root(@periodic, m)
        {:ok, new_root} = Merkle.root(@periodic, n)
        {:ok, proof} = Merkle.consistency_proof(@periodic, m, n)

        {m2, n2} =
          case which do
            :first -> {other_m, n}
            :second -> {m, other_n}
            :both -> {other_m, other_n}
          end

        altered = %{proof | tree_size_1: m2, tree_size_2: n2}
        rfc = RFC9162.consistency_roots(m2, n2, old_root, proof.consistency_path)

        # The roots the proof reaches at the altered sizes are the RFC's, and so is the
        # verdict, against the heads it claims.
        case Merkle.root_from_consistency_proof(old_root, altered) do
          {:ok, reached} -> assert {:ok, old_root, reached} == rfc
          {:error, :old_root_mismatch} -> refute match?({:ok, ^old_root, _}, rfc) or rfc == :fail
          {:error, _} -> assert rfc == :fail
        end

        assert Merkle.verify_consistency({m2, old_root}, altered, {n2, new_root}) ==
                 RFC9162.consistent?(m2, n2, old_root, new_root, proof.consistency_path)
      end
    end

    test "equal sizes: an empty path, against an equal root only", ctx do
      %{old_root: root, new_root: other} = ctx
      proof = %{tree_size_1: 3, tree_size_2: 3, consistency_path: []}

      assert Merkle.root_from_consistency_proof(root, proof) == {:ok, root}
      assert Merkle.verify_consistency({3, root}, proof, {3, root})
      refute Merkle.verify_consistency({3, root}, proof, {3, other})

      assert Merkle.root_from_consistency_proof(root, %{proof | consistency_path: [root]}) ==
               {:error, :wrong_path_length}
    end
  end

  describe "verification refuses" do
    test "a proof from size 0, even empty and from the empty root" do
      tree = Merkle.new(RFC9162.leaves(5))
      proof = %{tree_size_1: 0, tree_size_2: 5, consistency_path: []}

      assert Merkle.root_from_consistency_proof(Merkle.empty_root(), proof) ==
               {:error, :size_out_of_range}

      refute Merkle.verify_consistency({0, Merkle.empty_root()}, proof, Merkle.tree_head(tree))

      proof = %{tree_size_1: 0, tree_size_2: 0, consistency_path: []}
      empty = {0, Merkle.empty_root()}
      refute Merkle.verify_consistency(empty, proof, empty)
    end

    test "an old size above the new", ctx do
      %{old_root: old_root, new_root: new_root} = ctx
      proof = %{tree_size_1: 7, tree_size_2: 3, consistency_path: []}
      assert Merkle.root_from_consistency_proof(new_root, proof) == {:error, :size_out_of_range}
      refute Merkle.verify_consistency({7, new_root}, proof, {3, old_root})
    end

    test "any altered proof, and any other root or size", ctx do
      %{old_root: old_root, new_root: new_root, old_head: old_head, new_head: new_head} = ctx
      %{proof: proof} = ctx
      assert Merkle.verify_consistency(old_head, proof, new_head)

      for i <- 0..(length(proof.consistency_path) - 1) do
        altered = %{proof | consistency_path: List.replace_at(proof.consistency_path, i, h("x"))}
        refute Merkle.verify_consistency(old_head, altered, new_head), "node #{i}"
      end

      for altered <- [
            %{proof | tree_size_1: 2},
            %{proof | tree_size_1: 4},
            %{proof | consistency_path: Enum.reverse(proof.consistency_path)},
            %{proof | consistency_path: tl(proof.consistency_path)}
          ] do
        refute Merkle.verify_consistency(old_head, altered, new_head), inspect(altered)
      end

      refute Merkle.verify_consistency({3, h("x")}, proof, new_head)
      refute Merkle.verify_consistency(old_head, proof, {7, h("x")})
      refute Merkle.verify_consistency({7, new_root}, proof, {3, old_root})

      for {old, new} <- [
            {{2, old_root}, new_head},
            {{4, old_root}, new_head},
            {old_head, {6, new_root}},
            {old_head, {8, new_root}}
          ] do
        refute Merkle.verify_consistency(old, proof, new), inspect({old, new})
      end

      # A head's bad values are refused; a head of the wrong types raises.
      for bad <- [
            {3, binary_part(old_root, 0, 31)},
            {3, ""},
            {-1, old_root},
            {@max + 1, old_root}
          ] do
        refute Merkle.verify_consistency(bad, proof, new_head), inspect(bad)
        refute Merkle.verify_consistency(old_head, proof, bad), inspect(bad)
      end

      # A bitstring that is not whole bytes is not a binary.
      for bad <-
            [nil, old_root, {"3", old_root}, {3.0, old_root}, {3, nil}, {3, old_root, :x}] ++
              [{3, <<1::1>>}, {3, <<0::255>>}, {3, <<0::257>>}] do
        assert_raise FunctionClauseError, fn ->
          Merkle.verify_consistency(bad, proof, new_head)
        end

        assert_raise FunctionClauseError, fn ->
          Merkle.verify_consistency(old_head, proof, bad)
        end
      end
    end

    test "a tree that rewrote an old leaf, though its new root is its own", ctx do
      %{old_root: old_root} = ctx
      rewritten = RFC9162.leaves(7) |> List.replace_at(1, "rewritten")
      forked = Merkle.new(rewritten)
      {:ok, proof} = Merkle.consistency_proof(forked, 3, 7)

      assert Merkle.root_from_consistency_proof(old_root, proof) == {:error, :old_root_mismatch}
      refute Merkle.verify_consistency({3, old_root}, proof, Merkle.tree_head(forked))
    end

    test "an old root that is not 32 bytes, before anything else; one that is not a binary raises",
         ctx do
      %{old_root: old_root, proof: proof} = ctx

      for bad <- [hex(old_root), binary_part(old_root, 0, 31), old_root <> <<0>>, ""] do
        assert Merkle.root_from_consistency_proof(bad, proof) == {:error, :invalid_root}
        assert Merkle.root_from_consistency_proof(bad, :not_a_proof) == {:error, :invalid_root}
      end

      for bad <- [nil, :root, {:leaf_hash, old_root}, <<1::1>>, <<0::255>>, <<0::257>>] do
        assert_raise FunctionClauseError, fn -> Merkle.root_from_consistency_proof(bad, proof) end
      end
    end

    test "a proof that is not a proof", %{old_root: old_root} do
      for bad <- [
            nil,
            %{},
            %{tree_size_1: 3, tree_size_2: 7},
            %{tree_size_1: 3, tree_size_2: 7, path: []},
            %{leaf_index: 0, tree_size: 7, inclusion_path: []},
            %{tree_size_1: -1, tree_size_2: 7, consistency_path: []},
            %{tree_size_1: 3, tree_size_2: @max + 1, consistency_path: []},
            %{tree_size_1: "3", tree_size_2: 7, consistency_path: []},
            %{tree_size_1: 3, tree_size_2: 7, consistency_path: "nodes"}
          ] do
        assert Merkle.root_from_consistency_proof(old_root, bad) == {:error, :invalid_proof},
               inspect(bad)
      end
    end

    test "the checks run in order: old root, proof, sizes, cap, length, nodes, old root again",
         ctx do
      %{old_root: old_root, proof: proof} = ctx
      walk = &Merkle.root_from_consistency_proof/3

      assert walk.("", %{proof | tree_size_1: 0}, []) == {:error, :invalid_root}

      assert walk.(old_root, %{proof | tree_size_1: 0, consistency_path: :x}, []) ==
               {:error, :invalid_proof}

      assert walk.(old_root, %{proof | tree_size_1: 0, consistency_path: [:x]}, []) ==
               {:error, :size_out_of_range}

      huge = %{tree_size_1: 3, tree_size_2: Bitwise.bsl(1, 40), consistency_path: [:x]}
      assert walk.(old_root, huge, max_path_length: 32) == {:error, :path_too_long}

      assert walk.(old_root, %{proof | consistency_path: [:x]}, []) ==
               {:error, :wrong_path_length}

      nodes = List.replace_at(proof.consistency_path, 0, :x)
      assert walk.(old_root, %{proof | consistency_path: nodes}, []) == {:error, :invalid_node}
      assert walk.(h("other"), proof, []) == {:error, :old_root_mismatch}
    end

    test "counting stops one node past the length, however long the path is", ctx do
      %{old_root: old_root, proof: proof} = ctx
      long = %{proof | consistency_path: List.duplicate(:junk, 1_000_000)}
      {spent, result} = reductions(fn -> Merkle.root_from_consistency_proof(old_root, long) end)

      assert result == {:error, :wrong_path_length}
      assert spent < 10_000
    end

    property "never raises on anything a stranger sends, and refuses only for a documented reason" do
      # The proof is a stranger's; the tree heads are the caller's, so they have a head's
      # types here (the tests above pin what any other raises) and any values.
      check all(
              old_root <- one_of([Generators.hash(), binary(max_length: 40)]),
              new_root <- one_of([Generators.hash(), binary(max_length: 40)]),
              m <- one_of([Generators.uint64(), Generators.junk()]),
              n <- one_of([Generators.uint64(), Generators.junk()]),
              path <-
                one_of([
                  list_of(Generators.hash(), max_length: 66),
                  list_of(Generators.junk(), max_length: 3),
                  Generators.junk()
                ]),
              {old_size, new_size} <-
                one_of([
                  tuple({Generators.head_size_for(m), Generators.head_size_for(n)}),
                  tuple({Generators.head_size_for(n), Generators.head_size_for(m)})
                ]),
              max_runs: 2_000
            ) do
        proof = %{tree_size_1: m, tree_size_2: n, consistency_path: path}
        {old_head, new_head} = {{old_size, old_root}, {new_size, new_root}}

        # A path of the right length from an old size that is a power of two reaches some
        # root: the old root is its first node, so there is nothing else to check it by.
        # The root it reaches is the RFC's.
        expected = rfc_consistency_root(old_root, proof, 65)

        case Merkle.root_from_consistency_proof(old_root, proof) do
          {:ok, reached} -> assert expected == {:ok, reached}
          {:error, reason} -> assert expected == :refused and reason in @errors
        end

        assert Merkle.verify_consistency(old_head, proof, new_head) ==
                 rfc_consistent?(old_head, proof, new_head, 65)
      end
    end

    property "a real proof, changed or not, against its tree heads or near misses: the RFC's answer" do
      check all(
              {old_head, real, new_head} <- real_proof(),
              {_change, proof} <-
                Generators.mutated(real, :consistency_path, [:tree_size_1, :tree_size_2]),
              old <- Generators.near_head(old_head),
              new <- Generators.near_head(new_head),
              cap <- Generators.cap_for(length(real.consistency_path), 65),
              max_runs: 1_000
            ) do
        assert Merkle.verify_consistency(old_head, real, new_head)

        {_size, old_root} = old
        opts = [max_path_length: cap]
        expected = rfc_consistency_root(old_root, proof, cap)

        case Merkle.root_from_consistency_proof(old_root, proof, opts) do
          {:ok, reached} -> assert expected == {:ok, reached}
          {:error, reason} -> assert expected == :refused and reason in @errors
        end

        assert Merkle.verify_consistency(old, proof, new, opts) ==
                 rfc_consistent?(old, proof, new, cap)
      end
    end

    test "a struct carrying the proof's keys, as the map it is", ctx do
      %{old_root: old_root, new_root: new_root, old_head: old_head, new_head: new_head} = ctx
      stored = as_struct(ctx.proof)

      assert Merkle.root_from_consistency_proof(old_root, stored) == {:ok, new_root}
      assert Merkle.verify_consistency(old_head, stored, new_head)
      refute Merkle.verify_consistency(old_head, %{stored | tree_size_2: 6}, new_head)
    end
  end

  describe "the tree sizes" do
    # As with inclusion, neither size can be read out of a root: both come from the tree
    # heads, which verify_consistency/4 takes.

    test "a proof from 3 to 7 leaves still reaches the root claiming 6", ctx do
      %{old_root: old_root, new_root: new_root, proof: proof} = ctx
      claiming_6 = %{proof | tree_size_2: 6}

      assert Merkle.root_from_consistency_proof(old_root, claiming_6) == {:ok, new_root}
      refute Merkle.verify_consistency({3, old_root}, claiming_6, {7, new_root})
    end

    test "a proof into a 255-leaf tree still reaches its root with the new size raised to 256" do
      tree = Merkle.new(RFC9162.leaves(255))
      {255, root} = head = Merkle.tree_head(tree)

      still =
        Enum.count(1..254, fn m ->
          {:ok, old_root} = Merkle.root(tree, m)
          {:ok, proof} = Merkle.consistency_proof(tree, m, 255)
          raised = %{proof | tree_size_2: 256}
          refute Merkle.verify_consistency({m, old_root}, raised, head)
          Merkle.root_from_consistency_proof(old_root, raised) == {:ok, root}
        end)

      # The figure the module documentation and SECURITY.md quote.
      assert still == 254
    end
  end

  describe "options" do
    test ":max_path_length is an integer from 0 to 65, and nothing else is accepted", ctx do
      %{old_root: old_root, old_head: old_head, new_head: new_head, proof: proof} = ctx

      assert Merkle.verify_consistency(old_head, proof, new_head, max_path_length: 65)

      for bad <- [
            [max_path_length: 66],
            [max_path_length: -1],
            [max_path_length: nil],
            [encoding: :hex]
          ] do
        assert_raise ArgumentError, fn ->
          Merkle.root_from_consistency_proof(old_root, proof, bad)
        end

        assert_raise ArgumentError, fn ->
          Merkle.verify_consistency(old_head, proof, new_head, bad)
        end
      end

      # Options are checked even when the tree heads are refused anyway.
      assert_raise ArgumentError, fn ->
        Merkle.verify_consistency({0, ""}, nil, {0, ""}, max_path_length: 99)
      end
    end

    test "verify_consistency/4 applies :max_path_length: a proof of n nodes fails under a cap of n - 1",
         ctx do
      %{old_head: old_head, new_head: new_head, proof: proof} = ctx
      n = length(proof.consistency_path)
      assert n == 4

      refute Merkle.verify_consistency(old_head, proof, new_head, max_path_length: n - 1)
      assert Merkle.verify_consistency(old_head, proof, new_head, max_path_length: n)
    end
  end
end
