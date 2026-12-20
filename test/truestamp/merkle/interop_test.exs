# Copyright (c) 2025-2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Merkle.InteropTest do
  # Other implementations' published known answers, one file per implementation in
  # vectors/interop/, checked through the public API: trees from their leaf data or leaf
  # hashes, inclusion and consistency verdicts from leaf hashes, and the library's own
  # proofs where the file holds the tree. vectors/interop/README.md names every source,
  # and each file's Go program in interop/go/ regenerates and checks it against its
  # implementation (the :go_interop tests below run those).
  use ExUnit.Case, async: true

  import Truestamp.Merkle.TestHelpers

  alias Truestamp.Merkle
  alias Truestamp.Merkle.RFC9162

  @root Path.expand("../../..", __DIR__)
  @files @root |> Path.join("vectors/interop/*.json") |> Path.wildcard() |> Enum.sort()
  @go_dirs @root
           |> Path.join("interop/go/*/go.mod")
           |> Path.wildcard()
           |> Enum.map(&Path.dirname/1)
           |> Enum.reject(&(Path.basename(&1) == "ours"))
           |> Enum.sort()

  # One file and one Go program per implementation, and no fewer than these.
  @implementations ~w(certificate-transparency-go codenotary-merkletree cometbft-crypto-merkle
                      production-logs sigsum-go tessera transparency-dev-merkle x-mod-sumdb-tlog)

  # The implementations whose files must hold consistency proofs.
  @consistency ~w(sigsum-go tessera transparency-dev-merkle x-mod-sumdb-tlog)

  # Decoded when a test runs, not at compile time: the files are too large to embed.
  defp load(file), do: file |> File.read!() |> JSON.decode!()

  # A hash from a file is the bytes its lowercase hex spells, of whatever length, or the
  # value itself where it is not hex, which the library must refuse rather than raise on.
  defp hashes(list) when is_list(list), do: Enum.map(list, &bytes/1)
  defp hashes(other), do: other

  # A tree's leaf hashes: listed, or those of the leaf data its file's rule gives.
  defp leaf_hashes(%{"leaf_hashes" => hashes}) when is_list(hashes), do: hashes(hashes)

  defp leaf_hashes(%{"leaf_data_rule" => _rule} = tree),
    do: Enum.map(leaf_data(tree), &Merkle.leaf_hash/1)

  defp leaf_data(%{"leaf_data" => [_ | _] = data}), do: hashes(data)

  defp leaf_data(%{"leaf_data_rule" => %{"encoding" => encoding, "first" => first}} = tree),
    do: for(i <- first..(first + tree["tree_size"] - 1)//1, do: encode(encoding, i))

  defp leaf_data(_tree), do: nil

  defp encode("u16le", i), do: <<i::little-16>>
  defp encode("u64be", i), do: <<i::big-64>>
  defp encode("decimal_ascii", i), do: Integer.to_string(i)
  defp encode(other, _i), do: flunk("unknown leaf_data_rule encoding #{inspect(other)}")

  # The RFC 9162 answer: rfc9162_valid where the file settles one (the implementation or
  # its upstream test disagreed with the RFC or with each other), else the verdict.
  defp expected(c), do: Map.get(c, "rfc9162_valid", c["valid"])

  # What the library says from a leaf hash, at the sizes the case gives, against the tree
  # heads the case states. The proof is a stranger's: the library must answer, never
  # raise, for any proof a file holds, with negative indexes, hashes that are not 32 bytes
  # or size 0. The heads stand for the caller's, so each is an integer and the bytes its
  # hex spells, of whatever length: a root of another length is refused, not raised on.
  defp inclusion_verdict(c) do
    proof = %{
      leaf_index: c["leaf_index"],
      tree_size: c["tree_size"],
      inclusion_path: hashes(c["path"])
    }

    Merkle.verify_inclusion(
      {:leaf_hash, bytes(c["leaf_hash"])},
      proof,
      {c["tree_size"], bytes(c["root"])}
    )
  end

  defp consistency_verdict(c) do
    proof = %{
      tree_size_1: c["tree_size_1"],
      tree_size_2: c["tree_size_2"],
      consistency_path: hashes(c["path"])
    }

    Merkle.verify_consistency(
      {c["tree_size_1"], bytes(c["root_1"])},
      proof,
      {c["tree_size_2"], bytes(c["root_2"])}
    )
  end

  test "there is one file and one Go program per implementation, each with cases of both verdicts" do
    assert Enum.map(@files, &Path.basename(&1, ".json")) == @implementations
    assert Enum.map(@go_dirs, &Path.basename/1) == @implementations

    for file <- @files do
      fixture = load(file)
      name = Path.basename(file, ".json")
      assert [_ | _] = fixture["trees"], name
      assert [_ | _] = fixture["inclusion"], name
      assert Enum.any?(fixture["inclusion"], &expected/1), name
      assert Enum.any?(fixture["inclusion"], &(not expected(&1))), name

      if name in @consistency do
        assert [_ | _] = fixture["consistency"], name
        assert Enum.any?(fixture["consistency"], &expected/1), name
        assert Enum.any?(fixture["consistency"], &(not expected(&1))), name
      end
    end
  end

  test "vectors/interop/README.md's counts are the files'" do
    readme = File.read!(Path.join(@root, "vectors/interop/README.md"))

    counts =
      for file <- @files do
        fixture = load(file)

        {Path.basename(file),
         Enum.map(~w(trees inclusion consistency), &length(fixture[&1] || []))}
      end

    for {file, [trees, inclusion, consistency]} <- counts do
      [row] = Regex.run(~r/^\| `#{Regex.escape(file)}` \|.*$/m, readme)
      cells = row |> String.split(" | ") |> Enum.slice(4, 3)

      shown =
        Enum.map(
          cells,
          &if(&1 == "none", do: 0, else: &1 |> String.replace(",", "") |> String.to_integer())
        )

      assert shown == [trees, inclusion, consistency], file
    end

    [trees, inclusion, consistency] =
      counts |> Enum.map(&elem(&1, 1)) |> Enum.zip_with(&Enum.sum/1) |> Enum.map(&delimit/1)

    assert readme =~
             "That is #{trees} trees, #{inclusion} inclusion cases and #{consistency} consistency cases."
  end

  defp delimit(n), do: n |> Integer.to_string() |> String.replace(~r/\B(?=(\d{3})+$)/, ",")

  for file <- @files do
    @fixture_file file

    describe Path.basename(file, ".json") do
      test "the empty root and every node and leaf hash check" do
        fixture = load(@fixture_file)

        # Every file has both sections, so neither can go missing unnoticed.
        assert hex(Merkle.empty_root()) == fixture["empty_root"]
        assert [_ | _] = checks = fixture["hash_checks"]

        for check <- checks do
          case check do
            # node_hash/2 takes only 32-byte hashes, where Go's HashChildren hashes any
            # bytes: the published "N123"/"N456" checks have 4-byte children, so for those
            # the library must refuse, and the file must still follow the RFC's rule.
            %{"kind" => "node", "left" => left, "right" => right, "hash" => hash} ->
              {left, right} = {bytes(left), bytes(right)}

              if byte_size(left) == 32 and byte_size(right) == 32 do
                assert hex(Merkle.node_hash(left, right)) == hash, check["name"]
              else
                assert_raise FunctionClauseError, fn -> Merkle.node_hash(left, right) end
                assert hex(RFC9162.node_hash(left, right)) == hash, check["name"]
              end

            %{"kind" => "leaf", "input_hex" => input, "hash" => hash} ->
              assert hex(Merkle.leaf_hash(bytes(input))) == hash, check["name"]
          end
        end
      end

      test "every tree's root, from its leaf hashes and from its leaf data" do
        for tree <- load(@fixture_file)["trees"] do
          leaves = leaf_hashes(tree)
          assert length(leaves) == tree["tree_size"], tree["name"]
          assert hex(root_of(Merkle.from_leaf_hashes(leaves))) == tree["root"], tree["name"]

          if data = leaf_data(tree) do
            assert Enum.map(data, &Merkle.leaf_hash/1) == leaves, tree["name"]
            assert hex(root_of(Merkle.new(data))) == tree["root"], tree["name"]
          end
        end
      end

      test "every inclusion verdict" do
        for c <- load(@fixture_file)["inclusion"] do
          assert inclusion_verdict(c) == expected(c), "#{c["name"]}: expected #{expected(c)}"
        end
      end

      test "every consistency verdict" do
        for c <- load(@fixture_file)["consistency"] || [] do
          assert consistency_verdict(c) == expected(c), "#{c["name"]}: expected #{expected(c)}"
        end
      end

      test "the library's own proofs, and what they read, wherever the file holds the tree" do
        fixture = load(@fixture_file)

        trees =
          Map.new(fixture["trees"], fn tree ->
            {{tree["root"], tree["tree_size"]}, Merkle.from_leaf_hashes(leaf_hashes(tree))}
          end)

        for c <- fixture["inclusion"], expected(c), tree = trees[{c["root"], c["tree_size"]}] do
          assert {:ok, proof} = Merkle.inclusion_proof(tree, c["leaf_index"])
          assert Enum.map(proof.inclusion_path, &hex/1) == c["path"], c["name"]
        end

        for c <- fixture["consistency"] || [],
            expected(c),
            tree = trees[{c["root_2"], c["tree_size_2"]}] do
          assert {:ok, proof} = Merkle.consistency_proof(tree, c["tree_size_1"], c["tree_size_2"])
          assert Enum.map(proof.consistency_path, &hex/1) == c["path"], c["name"]
        end

        for c <- fixture["inclusion"], ids = c["subtrees"] do
          assert Merkle.inclusion_subtrees(c["leaf_index"], c["tree_size"]) ==
                   {:ok, subtrees(ids)},
                 c["name"]
        end

        for c <- fixture["consistency"] || [], ids = c["subtrees"] do
          assert Merkle.consistency_subtrees(c["tree_size_1"], c["tree_size_2"]) ==
                   {:ok, subtrees(ids)},
                 c["name"]
        end
      end
    end
  end

  describe "the Go programs behind the files" do
    # Excluded unless asked for (`mix test --include go_interop`): they need go on the
    # PATH, and network the first time to fetch each implementation. Each program
    # rebuilds its file from its implementation's own code and fails if the committed
    # file differs, and checks vectors/merkle.json with its implementation.
    @describetag :go_interop
    # A cold build of a program and its implementation can take minutes on a CI runner.
    @describetag timeout: 600_000

    for dir <- @go_dirs do
      @go_dir dir

      test Path.basename(dir) do
        go = System.find_executable("go") || flunk("the :go_interop tests need go on the PATH")
        fixtures = Path.join(@root, "vectors/interop/#{Path.basename(@go_dir)}.json")
        ours = Path.join(@root, "vectors/merkle.json")

        {output, status} =
          System.cmd(go, ["run", ".", "-fixtures", fixtures, "-ours", ours],
            cd: @go_dir,
            stderr_to_stdout: true
          )

        assert status == 0, output
      end
    end
  end
end
