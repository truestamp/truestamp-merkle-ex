# Copyright (c) 2025-2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

# Writes vectors/merkle.json, the library's known answers. README.md defines its fields.
#
#     elixir vectors/generate.exs           rewrite the file
#     elixir vectors/generate.exs --check   exit 1 if the file differs from this output
#
# Every value comes from test/support/rfc9162.ex, a transcription of RFC 9162 section 2.1
# made from the RFC rather than from lib/: the tree hash, the audit path and the
# consistency proof are the RFC's recursive definitions (MTH, PATH, PROOF and SUBPROOF),
# where the library works from perfect subtrees, and the two verification loops are
# written out from sections 2.1.3.2 and 2.1.4.2. This script runs with plain `elixir` and
# loads only that file, so it cannot load the library: a defect in one cannot hide in
# both. Every root it writes is checked against what the RFC's verification reaches, and
# every refusal against the RFC's loops.

# Under plain elixir a call into the library is an undefined module, which Elixir only
# warns about, so any warning loading the transcription fails the run.
{_, diagnostics} =
  Code.with_diagnostics(fn -> Code.require_file("../test/support/rfc9162.ex", __DIR__) end)

if diagnostics != [] do
  messages = Enum.map_join(diagnostics, "\n", & &1.message)
  raise "test/support/rfc9162.ex must load cleanly without the library:\n" <> messages
end

defmodule MerkleVectors do
  import Bitwise

  import Truestamp.Merkle.RFC9162,
    only: [
      sha256: 1,
      hex: 1,
      unhex: 1,
      leaf_hash: 1,
      tree: 1,
      periodic_tree: 0,
      root: 2,
      inclusion_path: 3,
      consistency_path: 3,
      inclusion_subtrees: 2,
      consistency_subtrees: 2,
      periodic_leaf: 1,
      walk: 4,
      consistency_root: 4
    ]

  @path Path.join(__DIR__, "merkle.json")
  @max 0xFFFF_FFFF_FFFF_FFFF

  def main(["--check"]) do
    if File.read!(@path) == render() do
      IO.puts("vectors/merkle.json is current")
    else
      IO.puts(:stderr, "vectors/merkle.json differs from what vectors/generate.exs writes")
      System.halt(1)
    end
  end

  def main([]) do
    File.write!(@path, render())
    IO.puts("wrote vectors/merkle.json")
  end

  def main(_), do: raise(ArgumentError, "usage: elixir vectors/generate.exs [--check]")

  # A proof's subtrees as the file spells them: [level, index].
  defp subtree_ids(subtrees), do: for({level, index} <- subtrees, do: [level, index])

  defp pow2(k), do: 1 <<< k

  # Both binary forms: two unsigned 64-bit big-endian integers, then each node's 32 bytes.
  defp binary_form(x, y, path), do: IO.iodata_to_binary([<<x::64, y::64>> | path])

  # ── The vectors ───────────────────────────────────────────────────────

  defp inclusion_case(t, index, size) do
    path = inclusion_path(t, index, size)

    obj([
      {"leaf_index", index},
      {"tree_size", size},
      {"inclusion_path", Enum.map(path, &hex/1)},
      {"subtrees", subtree_ids(inclusion_subtrees(index, size))},
      {"binary_hex", hex(binary_form(index, size, path))}
    ])
  end

  defp consistency_case(t, m, n) do
    path = consistency_path(t, m, n)

    obj([
      {"tree_size_1", m},
      {"tree_size_2", n},
      {"consistency_path", Enum.map(path, &hex/1)},
      {"subtrees", subtree_ids(consistency_subtrees(m, n))},
      {"binary_hex", hex(binary_form(m, n, path))}
    ])
  end

  # A tree with every root of a prefix, every inclusion proof at its size (or the
  # indexes given), and every consistency proof for 0 < m <= n (or the pairs given).
  defp tree_case(name, leaves, opts \\ []) do
    t = tree(leaves)
    n = length(leaves)
    indexes = Keyword.get(opts, :indexes, Enum.to_list(0..(n - 1)//1))
    pairs = Keyword.get(opts, :pairs, for(b <- 1..n//1, a <- 1..b//1, do: {a, b}))

    obj([
      {"name", name},
      {"leaf_data_hex", Enum.map(leaves, &hex/1)},
      {"tree_size", n},
      {"root", hex(root(t, n))},
      {"prefix_roots", for(size <- 0..n, do: hex(root(t, size)))},
      {"inclusion", for(index <- indexes, do: inclusion_case(t, index, n))},
      {"consistency", for({a, b} <- pairs, do: consistency_case(t, a, b))}
    ])
  end

  defp trees do
    # leaf-n: the leaf data are the 32 bytes of SHA-256("leaf1") to SHA-256("leaf<n>"),
    # the digests of 0.1.0's small trees in their key order, so the roots are 0.1.0's.
    small = for n <- 0..9, do: tree_case("leaf-#{n}", for(i <- 1..n//1, do: sha256("leaf#{i}")))

    lengths =
      for size <- [0, 1, 2, 31, 32, 33, 63, 64, 65, 255, 256, 4096],
          do: :binary.copy(<<size &&& 255>>, size)

    big = for i <- 1..300, do: sha256("bigleaf#{i}")

    small ++
      [
        # Every proof into sizes 16 and 17, the first a power of two.
        tree_case("leaf-17", for(i <- 1..17, do: sha256("leaf#{i}")),
          pairs: for(n <- [16, 17], m <- 1..n, do: {m, n})
        ),
        # Leaf data of twelve lengths, from none to 4 KiB: no length is special.
        tree_case("lengths", lengths,
          pairs: for(m <- 1..12, n <- Enum.uniq([m, m + 1, 12]), n <= 12, do: {m, n})
        ),
        # Equal leaves are leaves like any other.
        tree_case("repeated", List.duplicate("same", 5)),
        # 0.1.0's 300-entry tree, in its key order.
        tree_case("bigleaf-300", big,
          indexes: [0, 1, 149, 255, 256, 298, 299],
          pairs: [
            {1, 300},
            {2, 300},
            {3, 300},
            {128, 300},
            {255, 256},
            {256, 300},
            {299, 300},
            {300, 300},
            {150, 299},
            {7, 255}
          ]
        )
      ]
  end

  # Proofs a verifier must accept at sizes no tree in memory reaches, from the periodic
  # tree, with the root each reaches. Each takes 64-bit arithmetic: the indexes and sizes
  # have high bits set, and the longest proofs of each kind are here.
  defp inclusion_accepts do
    t = periodic_tree()

    for {name, index, size, cap} <- [
          {"one leaf, empty path", 0, 1, 64},
          {"32 nodes under a cap of 32", 0, pow2(32), 32},
          {"the last of 2^40 + 1 leaves", pow2(40), pow2(40) + 1, 64},
          {"the last of 2^63 + 1 leaves", pow2(63), pow2(63) + 1, 64},
          {"index 0 of 2^64 - 1 leaves: 64 nodes, the longest", 0, @max, 64},
          {"index 2^63 - 1 of 2^64 - 1 leaves: 64 nodes", pow2(63) - 1, @max, 64},
          {"index 2^64 - 2 of 2^64 - 1 leaves: 63 nodes", @max - 1, @max, 64},
          {"a one-node path at size 2^32 + 1 under a cap of 1", pow2(32), pow2(32) + 1, 1}
        ] do
      path = inclusion_path(t, index, size)
      leaf = periodic_leaf(index)

      obj([
        {"name", name},
        {"leaf", obj([{"data_hex", hex(leaf)}])},
        {"proof",
         obj([
           {"leaf_index", index},
           {"tree_size", size},
           {"inclusion_path", Enum.map(path, &hex/1)}
         ])},
        {"max_path_length", cap},
        {"root", hex(checked(walk(leaf_hash(leaf), index, size, path), root(t, size)))},
        {"binary_hex", hex(binary_form(index, size, path))}
      ])
    end
  end

  defp consistency_accepts do
    t = periodic_tree()

    for {name, m, n, cap} <- [
          {"2^63 - 1 to 2^64 - 1: 65 nodes, the longest", pow2(63) - 1, @max, 65},
          {"2^63 to 2^64 - 1: a power of two, so the old root is left out", pow2(63), @max, 65},
          {"2^32 - 1 to 2^32", pow2(32) - 1, pow2(32), 65},
          {"1 to 2^64 - 1", 1, @max, 65},
          {"2^64 - 2 to 2^64 - 1", @max - 1, @max, 65},
          {"2^64 - 1 to itself: an empty path", @max, @max, 0},
          {"3 to 2^40 under a cap of 41", 3, pow2(40), 41}
        ] do
      path = consistency_path(t, m, n)
      old_root = root(t, m)
      new_root = checked(consistency_root(m, n, old_root, path), root(t, n))

      obj([
        {"name", name},
        {"old_root", hex(old_root)},
        {"proof",
         obj([
           {"tree_size_1", m},
           {"tree_size_2", n},
           {"consistency_path", Enum.map(path, &hex/1)}
         ])},
        {"max_path_length", cap},
        {"new_root", hex(new_root)},
        {"binary_hex", hex(binary_form(m, n, path))}
      ])
    end
  end

  # The generator's own check: what it writes as a root is what the RFC's verification
  # reaches, and what the RFC's tree hash computes.
  defp checked(reached, expected) when reached == expected, do: reached

  defp checked(reached, expected),
    do: raise("verification reached #{inspect(reached)}, the tree hash #{inspect(expected)}")

  # The RFC's own loops must fail every refusal they can judge: one refused for its index,
  # sizes, path length or old root, whose leaf, roots and nodes are 32-byte hashes. (A
  # value of another length or type is refused by this library's types, before the RFC's
  # loops could run, and a cap on the path's length is this library's own.)
  @rfc_errors ~w(index_out_of_range size_out_of_range wrong_path_length old_root_mismatch)

  defp rfc_refuses!({name, leaf, proof, _cap, error} = refusal, :inclusion) do
    with true <- error in @rfc_errors,
         {:ok, leaf_hash} <- refusal_leaf(leaf),
         {:ok, [index, size], path} <-
           refusal_proof(proof, ["leaf_index", "tree_size"], "inclusion_path") do
      walk(leaf_hash, index, size, path) == :fail ||
        raise "RFC 9162 section 2.1.3.2 accepts the refusal #{inspect(name)}"
    end

    refusal
  end

  defp rfc_refuses!({name, old_root, proof, _cap, error} = refusal, :consistency) do
    with true <- error in @rfc_errors,
         {:ok, old_root} <- refusal_hash(old_root),
         {:ok, [m, n], path} <-
           refusal_proof(proof, ["tree_size_1", "tree_size_2"], "consistency_path") do
      consistency_root(m, n, old_root, path) == :fail ||
        raise "RFC 9162 section 2.1.4.2 accepts the refusal #{inspect(name)}"
    end

    refusal
  end

  defp refusal_leaf({:obj, [{"data_hex", data}]}), do: {:ok, leaf_hash(unhex(data))}
  defp refusal_leaf({:obj, [{"leaf_hash", hash}]}), do: refusal_hash(hash)
  defp refusal_leaf(_other), do: :error

  defp refusal_hash(<<_::binary-size(64)>> = text), do: {:ok, unhex(text)}
  defp refusal_hash(_other), do: :error

  defp refusal_proof({:obj, members}, size_keys, path_key) do
    members = Map.new(members)
    sizes = Enum.map(size_keys, &members[&1])
    hashes = Enum.map(List.wrap(members[path_key]), &refusal_hash/1)

    if Enum.all?(sizes, &(is_integer(&1) and &1 in 0..@max)) and is_list(members[path_key]) and
         Enum.all?(hashes, &match?({:ok, _}, &1)),
       do: {:ok, sizes, for({:ok, hash} <- hashes, do: hash)},
       else: :error
  end

  # A case about the order of two checks is named "<first> is (or are) checked before
  # <second>": its input fails both, and the error is the first's. The order is this
  # library's; another verifier may check the other way round and still refuse.
  defp order?(name), do: name =~ ~r/ (is|are) checked before /

  # Inputs a verifier must refuse, with the error it names. In a refusal, a path element
  # or root that is a string of lowercase hex stands for the bytes it spells, whatever
  # their length; any other JSON value stands for itself.
  defp inclusion_refusals do
    s = for i <- 1..3, do: hex(sha256("s#{i}"))
    [s1, s2, s3] = s
    leaf = obj([{"data_hex", hex("leaf")}])

    proof = fn index, size, path ->
      obj([{"leaf_index", index}, {"tree_size", size}, {"inclusion_path", path}])
    end

    good = proof.(0, 3, [s1, s2])
    longest = inclusion_path(periodic_tree(), 0, @max) |> Enum.map(&hex/1)

    [
      {"a leaf that is a number", 7, good, 64, "invalid_leaf"},
      {"a leaf that is null", nil, good, 64, "invalid_leaf"},
      {"a leaf hash of 31 bytes", obj([{"leaf_hash", binary_part(s1, 0, 62)}]), good, 64,
       "invalid_leaf"},
      {"a leaf hash of 33 bytes", obj([{"leaf_hash", s1 <> "00"}]), good, 64, "invalid_leaf"},
      {"leaf_index below 0", leaf, proof.(-1, 3, [s1, s2]), 64, "invalid_proof"},
      {"tree_size past 2^64 - 1", leaf, proof.(0, @max + 1, []), 64, "invalid_proof"},
      {"leaf_index past 2^64 - 1", leaf, proof.(@max + 1, @max, []), 64, "invalid_proof"},
      {"leaf_index as a string", leaf, proof.("0", 3, [s1, s2]), 64, "invalid_proof"},
      {"no inclusion_path member", leaf, obj([{"leaf_index", 0}, {"tree_size", 3}]), 64,
       "invalid_proof"},
      {"0.1.0's path member instead", leaf,
       obj([{"leaf_index", 0}, {"tree_size", 3}, {"path", [s1, s2]}]), 64, "invalid_proof"},
      {"a path that is not a list", leaf, proof.(0, 3, "not a list"), 64, "invalid_proof"},
      {"tree_size 0", leaf, proof.(0, 0, []), 64, "index_out_of_range"},
      {"leaf_index equal to tree_size", leaf, proof.(3, 3, [s1, s2]), 64, "index_out_of_range"},
      {"leaf_index past tree_size", leaf, proof.(9, 3, [s1, s2]), 64, "index_out_of_range"},
      {"a 33-node path under a cap of 32", leaf, proof.(0, pow2(33), []), 32, "path_too_long"},
      {"a whole 3-node path under a cap of 2", leaf, proof.(0, 7, [s1, s2, s3]), 2,
       "path_too_long"},
      {"one node short", leaf, proof.(0, 3, [s1]), 64, "wrong_path_length"},
      {"one node extra", leaf, proof.(0, 3, [s1, s2, s1]), 64, "wrong_path_length"},
      {"no nodes for two leaves", leaf, proof.(0, 2, []), 64, "wrong_path_length"},
      {"a node for one leaf", leaf, proof.(0, 1, [s1]), 64, "wrong_path_length"},
      {"one node short at a high index", leaf, proof.(pow2(40), pow2(40) + 1, []), 64,
       "wrong_path_length"},
      {"63 nodes for index 0 of 2^64 - 1 leaves", leaf, proof.(0, @max, Enum.drop(longest, -1)),
       64, "wrong_path_length"},
      {"65 nodes for index 0 of 2^64 - 1 leaves", leaf, proof.(0, @max, longest ++ [s1]), 64,
       "wrong_path_length"},
      {"a node of 31 bytes", leaf, proof.(0, 3, [s1, binary_part(s2, 0, 62)]), 64,
       "invalid_node"},
      {"a node of 33 bytes", leaf, proof.(0, 3, [s1, s2 <> "00"]), 64, "invalid_node"},
      {"a node of 64 bytes", leaf, proof.(0, 3, [s1, s2 <> s2]), 64, "invalid_node"},
      {"an empty node", leaf, proof.(0, 3, [s1, ""]), 64, "invalid_node"},
      {"a node that is null", leaf, proof.(0, 3, [s1, nil]), 64, "invalid_node"},
      {"a node that is a number", leaf, proof.(0, 3, [s1, 7]), 64, "invalid_node"},
      {"the leaf is checked before the proof", nil, proof.(9, 3, "x"), 64, "invalid_leaf"},
      {"the path's type is checked before the index", leaf, proof.(9, 3, "not a list"), 64,
       "invalid_proof"},
      {"the index is checked before the cap", leaf, proof.(pow2(40) - 1, pow2(40) - 1, []), 32,
       "index_out_of_range"},
      {"the cap is checked before the path length", leaf, proof.(0, pow2(40), [s1]), 32,
       "path_too_long"},
      {"the path length is checked before any node", leaf, proof.(0, 3, [7]), 64,
       "wrong_path_length"},
      {"the path length is checked before a node's length", leaf,
       proof.(0, 3, [binary_part(s1, 0, 62)]), 64, "wrong_path_length"}
    ]
    |> Enum.map(&rfc_refuses!(&1, :inclusion))
    |> Enum.map(fn {name, leaf, proof, cap, error} ->
      obj([
        {"name", name},
        {"leaf", leaf},
        {"proof", proof},
        {"max_path_length", cap},
        {"error", error},
        {"order", order?(name)}
      ])
    end)
  end

  defp consistency_refusals do
    t = tree(for i <- 1..7, do: sha256("leaf#{i}"))
    [c1, c2, c3, c4] = consistency_path(t, 3, 7) |> Enum.map(&hex/1)
    old3 = hex(root(t, 3))
    old4 = hex(root(t, 4))
    empty = hex(sha256(<<>>))

    proof = fn m, n, path ->
      obj([{"tree_size_1", m}, {"tree_size_2", n}, {"consistency_path", path}])
    end

    good = proof.(3, 7, [c1, c2, c3, c4])

    # The longest proof, from 2^63 - 1 leaves to 2^64 - 1, in the periodic tree.
    periodic = periodic_tree()
    big_m = pow2(63) - 1
    big_old = hex(root(periodic, big_m))
    [b1, b2 | b_rest] = longest = consistency_path(periodic, big_m, @max) |> Enum.map(&hex/1)

    [
      {"an old root of 31 bytes", binary_part(old3, 0, 62), good, 65, "invalid_root"},
      {"equal sizes, an empty path and an old root of 31 bytes", binary_part(old3, 0, 62),
       proof.(3, 3, []), 65, "invalid_root"},
      {"tree_size_1 below 0", old3, proof.(-1, 7, []), 65, "invalid_proof"},
      {"tree_size_2 past 2^64 - 1", old3, proof.(3, @max + 1, []), 65, "invalid_proof"},
      {"tree_size_1 as a string", old3, proof.("3", 7, []), 65, "invalid_proof"},
      {"no consistency_path member", old3, obj([{"tree_size_1", 3}, {"tree_size_2", 7}]), 65,
       "invalid_proof"},
      {"a path that is not a list", old3, proof.(3, 7, "x"), 65, "invalid_proof"},
      {"from size 0, empty, from the empty root", empty, proof.(0, 7, []), 65,
       "size_out_of_range"},
      {"from size 0 to size 0", empty, proof.(0, 0, []), 65, "size_out_of_range"},
      {"tree_size_1 above tree_size_2", old3, proof.(7, 3, []), 65, "size_out_of_range"},
      {"tree_size_1 above tree_size_2, with an empty path, one root for both", old4,
       proof.(4, 3, []), 65, "size_out_of_range"},
      {"a 42-node path under a cap of 41", old3, proof.(3, pow2(41), []), 41, "path_too_long"},
      {"a whole 4-node path under a cap of 3", old3, good, 3, "path_too_long"},
      {"equal sizes with a node", old3, proof.(3, 3, [c1]), 65, "wrong_path_length"},
      {"one node short", old3, proof.(3, 7, [c1, c2, c3]), 65, "wrong_path_length"},
      {"one node extra", old3, proof.(3, 7, [c1, c2, c3, c4, c1]), 65, "wrong_path_length"},
      {"no nodes between different sizes", old3, proof.(3, 7, []), 65, "wrong_path_length"},
      {"a power-of-two old size with its root included", old4,
       proof.(4, 7, [old4 | Enum.map(consistency_path(t, 4, 7), &hex/1)]), 65,
       "wrong_path_length"},
      {"a node of 31 bytes", old3, proof.(3, 7, [c1, c2, binary_part(c3, 0, 62), c4]), 65,
       "invalid_node"},
      {"a node that is null", old3, proof.(3, 7, [c1, nil, c3, c4]), 65, "invalid_node"},
      {"another old root", old4, good, 65, "old_root_mismatch"},
      {"the path's nodes swapped", old3, proof.(3, 7, [c2, c1, c3, c4]), 65, "old_root_mismatch"},
      {"64 nodes from 2^63 - 1 to 2^64 - 1 leaves", big_old,
       proof.(big_m, @max, Enum.drop(longest, -1)), 65, "wrong_path_length"},
      {"66 nodes from 2^63 - 1 to 2^64 - 1 leaves", big_old, proof.(big_m, @max, longest ++ [c1]),
       65, "wrong_path_length"},
      {"another old root from 2^63 - 1 to 2^64 - 1 leaves", old3, proof.(big_m, @max, longest),
       65, "old_root_mismatch"},
      {"the first two nodes swapped from 2^63 - 1 to 2^64 - 1 leaves", big_old,
       proof.(big_m, @max, [b2, b1 | b_rest]), 65, "old_root_mismatch"},
      {"the old root is checked before the proof", binary_part(old3, 0, 62), proof.(0, 7, "x"),
       65, "invalid_root"},
      {"the sizes are checked before the path length", old3, proof.(0, 7, [c1]), 65,
       "size_out_of_range"},
      {"the path length is checked before any node", old3, proof.(3, 7, [7]), 65,
       "wrong_path_length"},
      {"the nodes are checked before the old root", old4, proof.(3, 7, [c1, c2, c3, 7]), 65,
       "invalid_node"},
      {"the path length is checked before a node's length", old3,
       proof.(3, 7, [c1, c2, binary_part(c3, 0, 62)]), 65, "wrong_path_length"},
      {"a node's length is checked before the old root", old4,
       proof.(3, 7, [c1, c2, binary_part(c3, 0, 62), c4]), 65, "invalid_node"}
    ]
    |> Enum.map(&rfc_refuses!(&1, :consistency))
    |> Enum.map(fn {name, old_root, proof, cap, error} ->
      obj([
        {"name", name},
        {"old_root", old_root},
        {"proof", proof},
        {"max_path_length", cap},
        {"error", error},
        {"order", order?(name)}
      ])
    end)
  end

  # Binary forms the decoders must refuse, with the error each names.
  defp binary_refusals do
    [a, b] = [sha256("s1"), sha256("s2")]
    three = binary_form(0, 3, [a, b])

    inclusion = [
      {"no bytes", <<>>, "wrong_length"},
      {"15 bytes", :binary.copy(<<0>>, 15), "wrong_length"},
      {"tree_size 0", binary_form(0, 0, []), "index_out_of_range"},
      {"leaf_index equal to tree_size", binary_form(3, 3, [a, b]), "index_out_of_range"},
      {"one node short", binary_form(0, 3, [a]), "wrong_length"},
      {"one node extra", binary_form(0, 3, [a, b, a]), "wrong_length"},
      {"one byte extra", three <> <<0>>, "wrong_length"},
      {"one byte short", binary_part(three, 0, byte_size(three) - 1), "wrong_length"},
      {"the index is checked before the length", binary_form(3, 3, []), "index_out_of_range"}
    ]

    consistency = [
      {"no bytes", <<>>, "wrong_length"},
      {"15 bytes", :binary.copy(<<0>>, 15), "wrong_length"},
      {"tree_size_1 0", binary_form(0, 3, []), "size_out_of_range"},
      {"tree_size_1 above tree_size_2", binary_form(4, 3, []), "size_out_of_range"},
      {"equal sizes with a node", binary_form(3, 3, [a]), "wrong_length"},
      {"one node short", binary_form(3, 7, [a, b, a]), "wrong_length"},
      {"one byte extra", binary_form(3, 3, []) <> <<0>>, "wrong_length"},
      {"the sizes are checked before the length", binary_form(0, 3, [a]), "size_out_of_range"}
    ]

    for {kind, cases} <- [{"inclusion", inclusion}, {"consistency", consistency}],
        {name, bytes, error} <- cases do
      obj([
        {"name", "#{kind}: #{name}"},
        {"kind", kind},
        {"binary_hex", hex(bytes)},
        {"error", error}
      ])
    end
  end

  # A hash's text spellings: those a decoder must accept, with the hash, and those it
  # must refuse.
  defp hash_text do
    hash = sha256("text")
    h = hex(hash)
    zero = :binary.copy(<<0>>, 32)
    plus_slash = Base.decode64!("+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/8=")

    accepts = [
      {"hex", h, hash},
      {"base64", Base.encode64(hash), hash},
      {"base64", Base.encode64(zero), zero},
      {"base64", Base.encode64(plus_slash), plus_slash}
    ]

    non_hex =
      for tail <- ["g", "/", ":", "`", "  ", "zz", <<0>>],
          do: binary_part(h, 0, 64 - byte_size(tail)) <> tail

    z = Base.encode64(zero)

    refusals =
      [
        {"hex", String.upcase(h)},
        {"hex", h <> "\n"},
        {"hex", " " <> binary_part(h, 0, 63)},
        {"hex", binary_part(h, 0, 63)},
        {"hex", binary_part(h, 0, 62)},
        {"hex", h <> "ab"},
        {"hex", ""}
      ] ++
        Enum.map(non_hex, &{"hex", &1}) ++
        [
          {"base64", binary_part(z, 0, 42) <> "B="},
          {"base64", binary_part(z, 0, 42) <> "D="},
          {"base64", Base.url_encode64(plus_slash)},
          {"base64", Base.encode64(hash, padding: false)},
          {"base64", Base.encode64(hash) <> "\n"},
          {"base64", Base.encode64(binary_part(hash, 0, 31))},
          {"base64", Base.encode64(hash <> <<0>>)},
          {"base64", h}
        ]

    obj([
      {"accepts",
       for(
         {encoding, text, bytes} <- accepts,
         do: obj([{"encoding", encoding}, {"text", text}, {"hash", hex(bytes)}])
       )},
      {"refusals",
       for(
         {encoding, text} <- refusals,
         do: obj([{"encoding", encoding}, {"text_hex", hex(text)}])
       )}
    ])
  end

  defp document do
    obj([
      {"description",
       "Known answers for truestamp_merkle 0.2: RFC 9162 section 2.1 Merkle trees over leaf data in index order, with inclusion and consistency proofs. README.md defines every field; vectors/generate.exs writes this file from the RFC, independently of the library."},
      {"constants",
       obj([
         {"empty_root", hex(sha256(<<>>))},
         {"max_inclusion_path", 64},
         {"max_consistency_path", 65},
         {"max_tree_size", @max}
       ])},
      {"trees", trees()},
      {"inclusion_accepts", inclusion_accepts()},
      {"inclusion_refusals", inclusion_refusals()},
      {"consistency_accepts", consistency_accepts()},
      {"consistency_refusals", consistency_refusals()},
      {"binary_refusals", binary_refusals()},
      {"hash_text", hash_text()}
    ])
  end

  # ── Byte-stable JSON ──────────────────────────────────────────────────
  #
  # Objects keep the member order given here. Arrays of strings and objects put one
  # element per line, and so do arrays of arrays; an array of scalars stays on one line.
  # An object of scalars with at most two members stays on one line.

  defp obj(members), do: {:obj, members}

  defp render, do: IO.iodata_to_binary([emit(document(), 0), "\n"])

  defp emit({:obj, members}, indent) do
    if length(members) <= 2 and Enum.all?(members, fn {_, v} -> scalar?(v) end) do
      ["{", Enum.map_intersperse(members, ", ", &member(&1, indent)), "}"]
    else
      pad = String.duplicate("  ", indent + 1)
      body = Enum.map_intersperse(members, ",\n", &[pad, member(&1, indent + 1)])
      ["{\n", body, "\n", String.duplicate("  ", indent), "}"]
    end
  end

  defp emit([], _indent), do: "[]"

  defp emit(list, indent) when is_list(list) do
    if Enum.all?(list, &is_integer/1) do
      ["[", Enum.map_intersperse(list, ", ", &emit(&1, indent)), "]"]
    else
      pad = String.duplicate("  ", indent + 1)
      body = Enum.map_intersperse(list, ",\n", &[pad, emit(&1, indent + 1)])
      ["[\n", body, "\n", String.duplicate("  ", indent), "]"]
    end
  end

  defp emit(value, _indent), do: JSON.encode!(value)

  defp member({key, value}, indent), do: [JSON.encode!(key), ": ", emit(value, indent)]

  defp scalar?(value),
    do: is_binary(value) or is_integer(value) or is_boolean(value) or is_nil(value)
end

MerkleVectors.main(System.argv())
