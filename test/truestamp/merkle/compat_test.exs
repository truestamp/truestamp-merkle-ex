# Copyright (c) 2025-2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Merkle.CompatTest do
  # 0.1.0's known answers (test/fixtures/merkle-0.1.0.json, its vectors/merkle.json),
  # reproduced by 0.2.0. 0.1.0 sorted entries by key and took each 32-byte digest, spelled
  # in hex, as a leaf's data. A caller that sorts its entries the same way and gives the
  # digests' raw bytes to new/1 gets every root, path and stored binary 0.1.0 gave: the
  # hashing and the proofs did not change, only the API. This is the evidence that no
  # proof Truestamp has issued, stored or anchored needs migrating.
  use ExUnit.Case, async: true

  import Truestamp.Merkle.TestHelpers

  alias Truestamp.Merkle

  @fixture Path.expand("../../fixtures/merkle-0.1.0.json", __DIR__)

  defp load, do: @fixture |> File.read!() |> JSON.decode!()

  # 0.1.0 read a digest and a proof in hex. 0.2.0's caller decodes the digest with
  # decode_hash/2, parses the proof with decode_inclusion_proof/3, then walks it.
  defp walk_0_1_0(digest, proof, max_steps) do
    with {:ok, data} <- Merkle.decode_hash(digest, :hex),
         {:ok, proof} <-
           Merkle.decode_inclusion_proof(
             %{
               leaf_index: proof["leaf_index"],
               tree_size: proof["tree_size"],
               inclusion_path: proof["path"]
             },
             :hex,
             max_path_length: max_steps
           ),
         do: Merkle.root_from_inclusion_proof(data, proof)
  end

  # 0.1.0's order: byte-wise by key. Enum.sort_by/2 compares binaries byte by byte.
  defp sorted(entries), do: Enum.sort_by(entries, & &1["key"])

  test "the fixture is 0.1.0's, with every section this test reads" do
    fixture = load()
    assert fixture["description"] =~ "sorted by key"
    assert length(fixture["trees"]) == 11
    assert length(fixture["entry_refusals"]) == 32
    assert fixture["walk_accepts"] != []
    assert length(fixture["walk_refusals"]) == 54
    assert fixture["binary_refusals"] != []
  end

  test "every tree's root, and every path and binary form, sorted then built with new/1" do
    for tree <- load()["trees"] do
      entries = sorted(tree["entries"])
      merkle = Merkle.new(Enum.map(entries, &unhex(&1["digest"])))

      assert hex(root_of(merkle)) == tree["root"], tree["name"]
      assert Merkle.size(merkle) == tree["tree_size"]

      for path <- tree["paths"] do
        index = Enum.find_index(entries, &(&1["key"] == path["key"]))
        assert index == path["leaf_index"], tree["name"]

        {:ok, proof} = Merkle.inclusion_proof(merkle, index)

        assert Enum.map(proof.inclusion_path, &hex/1) == path["path"],
               "#{tree["name"]} #{path["key"]}"

        assert hex(Merkle.inclusion_proof_to_binary(proof)) == path["binary_hex"]
        head = Merkle.tree_head(merkle)
        assert Merkle.verify_inclusion(unhex(path["digest"]), proof, head)
      end
    end
  end

  test "every proof 0.1.0's walk accepted reaches the same root from the digest's bytes" do
    for accept <- load()["walk_accepts"] do
      assert {:ok, root} = walk_0_1_0(accept["digest"], accept["proof"], accept["max_steps"])
      assert hex(root) == accept["root"], accept["name"]

      {:ok, proof} = Merkle.inclusion_proof_from_binary(unhex(accept["binary_hex"]))
      assert Enum.map(proof.inclusion_path, &hex/1) == accept["proof"]["path"]
    end
  end

  test "every proof 0.1.0's walk refused is refused, for the same reason or its new name" do
    # 0.2.0's names for three of 0.1.0's: a digest is now leaf data the caller decodes, a
    # step is a node of the path, and a tree of size 0 has no index below its size.
    renamed = %{"invalid_leaf" => "invalid_hash", "too_many_steps" => "path_too_long"}

    for refusal <- load()["walk_refusals"] do
      assert {:error, reason} =
               walk_0_1_0(refusal["digest"], refusal["proof"], refusal["max_steps"])

      expected =
        if refusal["name"] == "tree_size 0",
          do: "index_out_of_range",
          else: Map.get(renamed, refusal["error"], refusal["error"])

      assert named?(reason, expected), refusal["name"]
    end
  end

  test "every digest 0.1.0 refused in an entry, decode_hash/2 refuses" do
    # 0.1.0 refused an entry for its digest or for its key. A digest is now leaf data the
    # caller decodes with decode_hash(digest, :hex), which refuses the same spellings. The
    # key refusals (its length, its characters, a key given twice) have no 0.2.0
    # counterpart: 0.2.0 has no keys, and takes its leaves in the order given.
    {key, digest} = Enum.split_with(load()["entry_refusals"], &(&1["name"] =~ ~r/\bkey\b/))
    assert {length(digest), length(key)} == {14, 18}

    for refusal <- digest, %{"digest" => text} <- refusal["entries"] do
      assert Merkle.decode_hash(text, :hex) == {:error, :invalid_hash}, refusal["name"]
    end

    # Every key refusal's digests are well spelled: only its keys were refused.
    for refusal <- key, %{"digest" => text} <- refusal["entries"] do
      assert {:ok, _hash} = Merkle.decode_hash(text, :hex), refusal["name"]
    end
  end

  test "every binary form 0.1.0 refused is refused, for the same reason" do
    for refusal <- load()["binary_refusals"] do
      assert {:error, reason} = Merkle.inclusion_proof_from_binary(unhex(refusal["binary_hex"]))
      assert named?(reason, refusal["error"]), refusal["name"]
    end
  end
end
