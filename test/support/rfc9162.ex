# Copyright (c) 2025-2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Merkle.RFC9162 do
  @moduledoc false

  # RFC 9162 section 2.1, transcribed as directly as possible: the oracle the tests hold
  # the library to, and the one vectors/generate.exs writes the known answers from (it
  # loads this file with Code.require_file/2). It uses only :crypto, Base and Bitwise,
  # never lib/. The tree hash, the audit path and the consistency proof are the RFC's
  # recursive definitions, where the library works from perfect subtrees, and the two
  # verification loops are written out from sections 2.1.3.2 and 2.1.4.2.

  import Bitwise

  def sha256(bytes), do: :crypto.hash(:sha256, bytes)
  def hex(bytes), do: Base.encode16(bytes, case: :lower)
  def unhex(text), do: Base.decode16!(text, case: :lower)

  def leaf_hash(data), do: sha256(<<0x00>> <> data)
  def node_hash(left, right), do: sha256(<<0x01>> <> left <> right)

  # k: the largest power of two smaller than n (n > 1).
  defp split(n), do: Enum.find(Stream.iterate(1, &(&1 * 2)), &(&1 * 2 >= n))

  # ── Trees ─────────────────────────────────────────────────────────────

  # A tree is a function from a leaf's index to its leaf hash, with the function that
  # computes MTH over a range of it, so that the same definitions serve a list of leaves
  # and a periodic tree of up to 2^64 - 1 leaves.
  def tree(leaves) do
    hashes = leaves |> Enum.map(&leaf_hash/1) |> List.to_tuple()
    %{leaf: &elem(hashes, &1), mth: &mth/3}
  end

  # A tree of up to 2^64 - 1 leaves, far past any list: leaf i is the data
  # periodic_leaf(i), "periodic <i mod 8>". A range's leaves depend only on where it
  # starts, mod 8, and its length, so MTH is memoized on those, and any hash is a few
  # hundred SHA-256 calls away.
  @periodic for(i <- 0..7, do: :crypto.hash(:sha256, <<0x00, "periodic #{i}">>))
            |> List.to_tuple()

  def periodic_tree, do: %{leaf: &elem(@periodic, rem(&1, 8)), mth: &periodic_mth/3}

  def periodic_leaf(i), do: "periodic #{rem(i, 8)}"

  defp periodic_mth(t, a, b) do
    key = {__MODULE__, rem(a, 8), b - a}

    with nil <- Process.get(key) do
      hash = mth(t, a, b)
      Process.put(key, hash)
      hash
    end
  end

  # The periodic tree as a function source.
  def periodic_subtree(subtree), do: subtree_hash(periodic_tree(), subtree)

  # 2.1.1: MTH(D[a:b]). MTH({}) = HASH(), MTH({d}) = HASH(0x00 || d), and otherwise
  # HASH(0x01 || MTH(D[a:a+k]) || MTH(D[a+k:b])).
  defp mth(_t, a, a), do: sha256(<<>>)
  defp mth(t, a, b) when b - a == 1, do: t.leaf.(a)

  defp mth(t, a, b) do
    k = split(b - a)
    node_hash(t.mth.(t, a, a + k), t.mth.(t, a + k, b))
  end

  def range_hash(t, {a, b}), do: t.mth.(t, a, b)
  def root(t, size), do: t.mth.(t, 0, size)

  # The hash of perfect subtree {level, index}: the 2^level leaves from index * 2^level.
  def subtree_hash(t, {level, index}),
    do: range_hash(t, {index <<< level, (index + 1) <<< level})

  # 2.1.3.1: PATH(m, D[a:b]), as the ranges its nodes cover, bottom to top.
  def path_ranges(_m, a, b) when b - a == 1, do: []

  def path_ranges(m, a, b) do
    k = split(b - a)

    if m < k,
      do: path_ranges(m, a, a + k) ++ [{a + k, b}],
      else: path_ranges(m - k, a + k, b) ++ [{a, a + k}]
  end

  # 2.1.4.1: SUBPROOF(m, D[a:b], b?), as ranges, bottom to top. PROOF(m, D[n]) is
  # SUBPROOF(m, D[0:n], true), for 0 < m <= n. (The RFC writes 0 < m < n for PROOF, and
  # gives SUBPROOF(m, D[m], true) = {} for m = n.)
  def subproof_ranges(m, a, b, true) when m == b - a, do: []
  def subproof_ranges(m, a, b, false) when m == b - a, do: [{a, b}]

  def subproof_ranges(m, a, b, complete) do
    k = split(b - a)

    if m <= k,
      do: subproof_ranges(m, a, a + k, complete) ++ [{a + k, b}],
      else: subproof_ranges(m - k, a + k, b, false) ++ [{a, a + k}]
  end

  def inclusion_path(t, index, size),
    do: Enum.map(path_ranges(index, 0, size), &range_hash(t, &1))

  def consistency_path(t, m, n),
    do: Enum.map(subproof_ranges(m, 0, n, true), &range_hash(t, &1))

  # The perfect subtrees {level, index} whose hashes make up a range, in the order a
  # verifier folds them: right to left, from the lowest level up. Every range PATH and
  # SUBPROOF name starts on a multiple of a power of two at least its length, so its
  # subtrees are the binary digits of its length.
  def subtrees({a, b}) do
    {list, _} =
      for bit <- 63..0//-1, (b - a &&& 1 <<< bit) != 0, reduce: {[], a} do
        {acc, start} -> {[{bit, start >>> bit} | acc], start + (1 <<< bit)}
      end

    list
  end

  # The perfect subtrees PATH(index, D[size]) and PROOF(m, D[n]) are made from, range by
  # range, bottom to top.
  def inclusion_subtrees(index, size),
    do: Enum.flat_map(path_ranges(index, 0, size), &subtrees/1)

  def consistency_subtrees(m, n), do: Enum.flat_map(subproof_ranges(m, 0, n, true), &subtrees/1)

  # The same over a list of leaf data: MTH(D[n]) and PROOF(m, D[n]).
  def mth(list), do: root(tree(list), length(list))
  def proof(m, list), do: consistency_path(tree(list), m, length(list))

  # ── Verification ──────────────────────────────────────────────────────

  # 2.1.3.2: the root an inclusion proof reaches from a leaf hash, or :fail.
  def walk(leaf_hash, index, size, path) do
    if index >= size, do: :fail, else: inclusion_loop(index, size - 1, leaf_hash, path)
  end

  defp inclusion_loop(_f, s, r, []), do: if(s == 0, do: r, else: :fail)
  defp inclusion_loop(_f, 0, _r, [_ | _]), do: :fail

  defp inclusion_loop(f, s, r, [p | rest]) do
    if (f &&& 1) == 1 or f == s do
      {f, s} = until_odd(f, s)
      inclusion_loop(f >>> 1, s >>> 1, node_hash(p, r), rest)
    else
      inclusion_loop(f >>> 1, s >>> 1, node_hash(r, p), rest)
    end
  end

  # 2.1.4.2 for 0 < first < second, and section 5.3's empty proof for first = second.
  # Anything else fails.
  def consistent?(first, second, first_hash, second_hash, path),
    do: consistency_root(first, second, first_hash, path) == second_hash

  # The second root 2.1.4.2 reaches, sr, when the first, fr, is first_hash; else :fail.
  def consistency_root(first, second, first_hash, path) do
    case consistency_roots(first, second, first_hash, path) do
      {:ok, ^first_hash, sr} -> sr
      _mismatch_or_fail -> :fail
    end
  end

  # The two roots 2.1.4.2 reaches, fr and sr, before step 7 compares them with the roots
  # given, or :fail where a step fails. Equal sizes reach first_hash with an empty path.
  def consistency_roots(first, second, first_hash, path) do
    cond do
      first <= 0 or first > second -> :fail
      first == second -> if path == [], do: {:ok, first_hash, first_hash}, else: :fail
      # Step 1: an empty path fails.
      path == [] -> :fail
      true -> consistency_loop(first, second, first_hash, path)
    end
  end

  defp consistency_loop(first, second, first_hash, path) do
    # Step 2: if first is an exact power of 2, prepend first_hash.
    path = if (first &&& first - 1) == 0, do: [first_hash | path], else: path
    # Step 3: fn = first - 1, sn = second - 1; while LSB(fn) is set, shift both right.
    {f, s} = while_odd(first - 1, second - 1)
    # Step 4: fr and sr are the first value of the path.
    [c | rest] = path
    consistency_steps(f, s, c, c, rest)
  end

  defp consistency_steps(_f, s, fr, sr, []), do: if(s == 0, do: {:ok, fr, sr}, else: :fail)
  defp consistency_steps(_f, 0, _fr, _sr, [_ | _]), do: :fail

  defp consistency_steps(f, s, fr, sr, [c | rest]) do
    if (f &&& 1) == 1 or f == s do
      {f, s} = until_odd(f, s)
      consistency_steps(f >>> 1, s >>> 1, node_hash(c, fr), node_hash(c, sr), rest)
    else
      consistency_steps(f >>> 1, s >>> 1, fr, node_hash(sr, c), rest)
    end
  end

  # The one path length 2.1.3.2's loop accepts, for leaf_index < tree_size: the steps it
  # takes until sn reaches 0.
  def inclusion_length(index, size) when index < size, do: count(index, size - 1, 0)

  # The one path length 2.1.4.2 accepts, for 0 < first <= second: the nodes its steps
  # consume, less the old root it prepends when first is a power of two.
  def consistency_length(first, first), do: 0

  def consistency_length(first, second) do
    {f, s} = while_odd(first - 1, second - 1)
    1 + count(f, s, 0) - if((first &&& first - 1) == 0, do: 1, else: 0)
  end

  defp count(_f, 0, n), do: n

  defp count(f, s, n) do
    {f, s} = if (f &&& 1) == 1 or f == s, do: until_odd(f, s), else: {f, s}
    count(f >>> 1, s >>> 1, n + 1)
  end

  defp until_odd(f, s),
    do: if((f &&& 1) == 1 or f == 0, do: {f, s}, else: until_odd(f >>> 1, s >>> 1))

  defp while_odd(f, s), do: if((f &&& 1) == 1, do: while_odd(f >>> 1, s >>> 1), else: {f, s})

  # Leaf data of varied lengths, so a library that assumed one length would fail: the
  # i-th leaf is i copies of a byte, cycling through 0 to 40 bytes, with its index
  # appended so no two leaves are equal.
  def leaves(n, label \\ "leaf") do
    for i <- 0..(n - 1)//1, do: :binary.copy(<<rem(i, 251)>>, rem(i, 41)) <> "#{label}#{i}"
  end
end
