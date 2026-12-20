# Copyright (c) 2025-2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Merkle.VectorsTest do
  # The library must reproduce every value in vectors/merkle.json, which
  # vectors/generate.exs writes from test/support/rfc9162.ex, without the library.
  use ExUnit.Case, async: true

  import Truestamp.Merkle.TestHelpers

  alias Truestamp.Merkle

  @vectors_path Path.expand("../../../vectors/merkle.json", __DIR__)
  @readme_path Path.expand("../../../README.md", __DIR__)
  @external_resource @vectors_path
  @external_resource @readme_path
  @vectors @vectors_path |> File.read!() |> JSON.decode!()

  # The parts of the file a test body reads. A body that named @vectors would compile the
  # whole decoded file into it, and one that named @tree twice would hold that tree twice,
  # so each body reads only its slice, once.
  @sections ~w(trees inclusion_accepts inclusion_refusals consistency_accepts consistency_refusals binary_refusals)
  @section_lengths Map.new(@sections, &{&1, length(@vectors[&1])})
  @constants @vectors["constants"]
  @hash_text @vectors["hash_text"]
  @binary_refusals @vectors["binary_refusals"]
  @tree_roots Map.new(@vectors["trees"], &{&1["name"], &1["root"]})

  # The members of a proof object, as the library's atom keys. 0.1.0's "path" is here so a
  # case can show it is no longer read. Any other member keeps its own name.
  @fields Map.new(
            ~w(leaf_index tree_size inclusion_path tree_size_1 tree_size_2 consistency_path path),
            &{&1, String.to_atom(&1)}
          )

  # The text encodings the file names.
  @encodings %{"hex" => :hex, "base64" => :base64}

  # In a refusal, a string of lowercase hex stands for the bytes it spells, whatever their
  # length; any other JSON value stands for itself.
  defp proof(%{} = json) do
    Map.new(json, fn
      {key, path} when key in ["inclusion_path", "consistency_path", "path"] and is_list(path) ->
        {@fields[key], Enum.map(path, &bytes/1)}

      {key, other} ->
        {Map.get(@fields, key, key), other}
    end)
  end

  defp proof(other), do: other

  defp leaf(%{"data_hex" => data}), do: unhex(data)
  defp leaf(%{"leaf_hash" => hash}), do: {:leaf_hash, bytes(hash)}
  defp leaf(other), do: other

  test "every section the tests loop over has cases, so no loop can pass empty" do
    lengths = @section_lengths
    for section <- @sections, do: assert(lengths[section] > 0, section)

    hash_text = @hash_text
    assert [_ | _] = hash_text["accepts"]
    assert [_ | _] = hash_text["refusals"]
  end

  test "the constants: the empty root, the two longest paths and the largest tree size" do
    constants = @constants
    assert hex(Merkle.empty_root()) == constants["empty_root"]
    assert constants["max_inclusion_path"] == 64
    assert constants["max_consistency_path"] == 65
    assert constants["max_tree_size"] == 0xFFFF_FFFF_FFFF_FFFF
  end

  describe "trees" do
    for tree <- @vectors["trees"] do
      @tree tree

      test "#{tree["name"]}: the root of every prefix, every proof in both forms, and what each reads" do
        tree = @tree
        leaves = Enum.map(tree["leaf_data_hex"], &unhex/1)
        merkle = Merkle.new(leaves)
        name = tree["name"]

        assert hex(root_of(merkle)) == tree["root"], name
        assert Merkle.size(merkle) == tree["tree_size"]

        prefix_roots = Enum.map(tree["prefix_roots"], &unhex/1)

        for {root, size} <- Enum.with_index(prefix_roots),
            do: assert(Merkle.root(merkle, size) == {:ok, root}, "#{name} size #{size}")

        for c <- tree["inclusion"] do
          {:ok, proof} = Merkle.inclusion_proof(merkle, c["leaf_index"], c["tree_size"])
          assert Enum.map(proof.inclusion_path, &hex/1) == c["inclusion_path"], name
          assert hex(Merkle.inclusion_proof_to_binary(proof)) == c["binary_hex"]
          assert Merkle.inclusion_proof_from_binary(unhex(c["binary_hex"])) == {:ok, proof}

          assert Merkle.inclusion_subtrees(c["leaf_index"], c["tree_size"]) ==
                   {:ok, subtrees(c["subtrees"])}

          leaf = Enum.at(leaves, c["leaf_index"])
          assert Merkle.verify_inclusion(leaf, proof, Merkle.tree_head(merkle))
        end

        for c <- tree["consistency"] do
          {m, n} = {c["tree_size_1"], c["tree_size_2"]}
          {:ok, proof} = Merkle.consistency_proof(merkle, m, n)

          assert Enum.map(proof.consistency_path, &hex/1) == c["consistency_path"],
                 "#{name} #{m} #{n}"

          assert hex(Merkle.consistency_proof_to_binary(proof)) == c["binary_hex"]
          assert Merkle.consistency_proof_from_binary(unhex(c["binary_hex"])) == {:ok, proof}
          assert Merkle.consistency_subtrees(m, n) == {:ok, subtrees(c["subtrees"])}

          assert Merkle.verify_consistency(
                   {m, Enum.at(prefix_roots, m)},
                   proof,
                   {n, Enum.at(prefix_roots, n)}
                 )
        end
      end
    end
  end

  describe "accepts" do
    for accept <- @vectors["inclusion_accepts"] do
      @accept accept

      test "inclusion: #{accept["name"]}" do
        accept = @accept
        proof = proof(accept["proof"])
        opts = [max_path_length: accept["max_path_length"]]
        root = unhex(accept["root"])

        assert Merkle.root_from_inclusion_proof(leaf(accept["leaf"]), proof, opts) == {:ok, root}

        assert Merkle.verify_inclusion(
                 leaf(accept["leaf"]),
                 proof,
                 {proof.tree_size, root},
                 opts
               )

        assert hex(Merkle.inclusion_proof_to_binary(proof)) == accept["binary_hex"]
        assert Merkle.inclusion_proof_from_binary(unhex(accept["binary_hex"])) == {:ok, proof}
      end
    end

    for accept <- @vectors["consistency_accepts"] do
      @accept accept

      test "consistency: #{accept["name"]}" do
        accept = @accept
        proof = proof(accept["proof"])
        opts = [max_path_length: accept["max_path_length"]]
        {old_root, new_root} = {unhex(accept["old_root"]), unhex(accept["new_root"])}

        assert Merkle.root_from_consistency_proof(old_root, proof, opts) == {:ok, new_root}

        assert Merkle.verify_consistency(
                 {proof.tree_size_1, old_root},
                 proof,
                 {proof.tree_size_2, new_root},
                 opts
               )

        assert hex(Merkle.consistency_proof_to_binary(proof)) == accept["binary_hex"]
        assert Merkle.consistency_proof_from_binary(unhex(accept["binary_hex"])) == {:ok, proof}
      end
    end
  end

  describe "refusals" do
    for refusal <- @vectors["inclusion_refusals"] do
      @refusal refusal

      test "inclusion: #{refusal["name"]}" do
        refusal = @refusal
        leaf = leaf(refusal["leaf"])
        proof = proof(refusal["proof"])
        opts = [max_path_length: refusal["max_path_length"]]
        error = refusal["error"]

        assert {:error, reason} = Merkle.root_from_inclusion_proof(leaf, proof, opts)
        assert named?(reason, error)

        for root <- [Merkle.empty_root(), h("any")],
            size <- [0, 3, proof[:tree_size]],
            is_integer(size) do
          refute Merkle.verify_inclusion(leaf, proof, {size, root}, opts)
        end

        # Parsing refuses the same proofs for the same reasons, from the proof on.
        if error != "invalid_leaf",
          do: assert(Merkle.decode_inclusion_proof(proof, :raw, opts) == {:error, reason})
      end
    end

    for refusal <- @vectors["consistency_refusals"] do
      @refusal refusal

      test "consistency: #{refusal["name"]}" do
        refusal = @refusal
        old_root = bytes(refusal["old_root"])
        proof = proof(refusal["proof"])
        opts = [max_path_length: refusal["max_path_length"]]
        error = refusal["error"]

        assert {:error, reason} = Merkle.root_from_consistency_proof(old_root, proof, opts)
        assert named?(reason, error)

        # Refused at the sizes it claims, wherever a tree head can state them.
        with %{tree_size_1: m, tree_size_2: n} when is_integer(m) and is_integer(n) <- proof do
          refute Merkle.verify_consistency({m, old_root}, proof, {n, old_root}, opts)
        end

        if error not in ["invalid_root", "old_root_mismatch"] do
          assert {:error, reason} = Merkle.decode_consistency_proof(proof, :raw, opts)
          assert named?(reason, error)
        end
      end
    end

    test "every binary form the decoders refuse, naming why" do
      for refusal <- @binary_refusals do
        decode =
          case refusal["kind"] do
            "inclusion" -> &Merkle.inclusion_proof_from_binary/1
            "consistency" -> &Merkle.consistency_proof_from_binary/1
          end

        assert {:error, reason} = decode.(unhex(refusal["binary_hex"]))
        assert named?(reason, refusal["error"]), refusal["name"]
      end
    end
  end

  test "every hash spelling a decoder accepts, and every one it refuses" do
    hash_text = @hash_text

    for %{"encoding" => encoding, "text" => text, "hash" => hash} <- hash_text["accepts"] do
      encoding = Map.fetch!(@encodings, encoding)
      assert Merkle.decode_hash(text, encoding) == {:ok, unhex(hash)}
      assert Merkle.encode_hash(unhex(hash), encoding) == text
    end

    for %{"encoding" => encoding, "text_hex" => text} <- hash_text["refusals"] do
      assert Merkle.decode_hash(unhex(text), Map.fetch!(@encodings, encoding)) ==
               {:error, :invalid_hash},
             inspect(unhex(text))
    end
  end

  test "every hash and binary form the README prints is in the vectors file" do
    readme = File.read!(@readme_path)
    vectors = File.read!(@vectors_path)
    printed = ~r/\b[0-9a-f]{64,}\b/ |> Regex.scan(readme) |> List.flatten()

    # The empty root, the small-tree roots, a path node, a binary form and the large root.
    assert length(Enum.uniq(printed)) >= 12
    assert Enum.reject(printed, &String.contains?(vectors, &1)) == []

    # And each row of the small trees' table is that tree's root.
    rows = Regex.scan(~r/^\| (\d) \| `([0-9a-f]{64})` \|$/m, readme, capture: :all_but_first)
    roots = @tree_roots
    assert length(rows) == 9
    for [n, root] <- rows, do: assert(roots["leaf-#{n}"] == root, "leaf-#{n}")
  end
end
