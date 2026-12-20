# Copyright (c) 2025-2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Merkle.Shape do
  @moduledoc false

  # The shape of a proof, from its index and sizes alone, with no hash in sight: which
  # sizes have a proof, how a proof's nodes split and how many there are, which range of
  # leaves each node covers, and which perfect subtrees make up each range.
  #
  # Two computations meet here. Verification splits a proof as transparency-dev/merkle
  # does (decompInclProof), in closed form; generation walks RFC 9162's recursive PATH
  # and SUBPROOF (sections 2.1.3.1 and 2.1.4.1). The tests hold the lengths the two give
  # equal for every size up to a few hundred and at the edges of the 64-bit range.
  #
  # A range {a, b} is the leaves a to b - 1. A perfect subtree {level, index} is the range
  # {index * 2^level, (index + 1) * 2^level}: transparency-dev/merkle's compact.NodeID.

  import Bitwise

  @max_size 0xFFFF_FFFF_FFFF_FFFF

  @typedoc "A range of leaves {a, b}: leaves a to b - 1."
  @type range :: {non_neg_integer(), pos_integer()}

  @typedoc "A perfect subtree {level, index}."
  @type subtree :: {0..63, non_neg_integer()}

  # ── Which sizes have a proof ───────────────────────────────────────────

  @doc "Whether a term is an integer from 0 to 2^64 - 1, a size a proof may state."
  defguard uint64?(term) when is_integer(term) and term >= 0 and term <= @max_size

  @doc "Whether `index` and `size` place a leaf in a tree: `0 <= index < size < 2^64`."
  defguard inclusion?(index, size) when uint64?(index) and uint64?(size) and index < size

  @doc "Whether two sizes have a consistency proof: `0 < size_1 <= size_2 < 2^64`."
  defguard consistency?(size_1, size_2)
           when uint64?(size_1) and uint64?(size_2) and size_1 > 0 and size_1 <= size_2

  # ── Splits and lengths ────────────────────────────────────────────────

  @doc """
  The inclusion proof of `index` in a tree of `size` leaves, split as
  transparency-dev/merkle's decompInclProof splits it: `inner` nodes below the level
  where the paths to `index` and to the last leaf part, then `border` nodes above it, each
  a left sibling. Its length is `inner + border`.
  """
  @spec inclusion_split(non_neg_integer(), pos_integer()) ::
          {non_neg_integer(), non_neg_integer()}
  def inclusion_split(index, size) do
    inner = bit_length(bxor(index, size - 1))
    {inner, popcount(index >>> inner)}
  end

  @doc """
  The consistency proof from `size_1` to `size_2` leaves, `size_1 < size_2`, split as
  transparency-dev/merkle's VerifyConsistency splits it: a `seed` node, the root of the
  old tree's rightmost perfect subtree, at level `shift`, unless the old tree is that
  subtree (a power of two), whose root the verifier holds; then the `inner` and `border`
  nodes of the old tree's last leaf's inclusion proof, from level `shift` up.
  """
  @spec consistency_split(pos_integer(), pos_integer()) ::
          {0..1, 0..63, non_neg_integer(), non_neg_integer()}
  def consistency_split(size_1, size_2) do
    shift = trailing_zeros(size_1)
    {inner, border} = inclusion_split(size_1 - 1, size_2)
    seed = if size_1 == 1 <<< shift, do: 0, else: 1
    {seed, shift, inner - shift, border}
  end

  @doc "The length of the inclusion proof of `index` in a tree of `size` leaves."
  @spec inclusion_length(non_neg_integer(), pos_integer()) :: non_neg_integer()
  def inclusion_length(index, size) do
    {inner, border} = inclusion_split(index, size)
    inner + border
  end

  @doc "The length of the consistency proof from `size_1` to `size_2` leaves. Equal sizes need none."
  @spec consistency_length(pos_integer(), pos_integer()) :: non_neg_integer()
  def consistency_length(size, size), do: 0

  def consistency_length(size_1, size_2) do
    {seed, _shift, inner, border} = consistency_split(size_1, size_2)
    seed + inner + border
  end

  # ── Ranges, in proof order ────────────────────────────────────────────

  @doc """
  The range each node of the inclusion proof of `index` covers, bottom to top: RFC 9162
  section 2.1.3.1's PATH.
  """
  @spec inclusion_ranges(non_neg_integer(), pos_integer()) :: [range()]
  def inclusion_ranges(index, size), do: path(index, 0, size, [])

  # PATH(m, D[a:b]), accumulated top down, so the list ends up bottom to top.
  defp path(_m, a, b, acc) when b - a == 1, do: acc

  defp path(m, a, b, acc) do
    k = split(b - a)

    if m < a + k,
      do: path(m, a, a + k, [{a + k, b} | acc]),
      else: path(m, a + k, b, [{a, a + k} | acc])
  end

  @doc """
  The range each node of the consistency proof from `size_1` to `size_2` covers, bottom to
  top: RFC 9162 section 2.1.4.1's SUBPROOF. Empty when the sizes are equal.
  """
  @spec consistency_ranges(pos_integer(), pos_integer()) :: [range()]
  def consistency_ranges(size_1, size_2), do: subproof(size_1, 0, size_2, true, [])

  # SUBPROOF(m, D[a:b], complete), accumulated top down.
  defp subproof(m, a, b, complete, acc) when m == b - a,
    do: if(complete, do: acc, else: [{a, b} | acc])

  defp subproof(m, a, b, complete, acc) do
    k = split(b - a)

    if m <= k,
      do: subproof(m, a, a + k, complete, [{a + k, b} | acc]),
      else: subproof(m - k, a + k, b, false, [{a, a + k} | acc])
  end

  # ── Perfect subtrees ──────────────────────────────────────────────────

  @doc """
  The perfect subtrees whose hashes make up the range `{a, b}`, right to left: from the
  lowest level up, the order in which a node over them is folded, and the order
  transparency-dev/merkle lists an ephemeral node's subtrees in. A perfect range is one
  subtree. Every range a proof names starts on a multiple of a power of two at least its
  own length, so its subtrees are the binary digits of its length, largest on the left.
  """
  @spec subtrees(range()) :: [subtree()]
  def subtrees({a, b}), do: subtrees(a, b, [])

  defp subtrees(a, b, acc) do
    size = b - a

    if power_of_two?(size) do
      level = trailing_zeros(size)
      [{level, a >>> level} | acc]
    else
      k = split(size)
      subtrees(a + k, b, subtrees(a, a + k, acc))
    end
  end

  @doc """
  The level and index of the node over the range `{a, b}` in a tree built level by
  level, carrying an unpaired node up unchanged: level ceil(log2(b - a)), index
  `a >>> level`. In a tree of exactly `b` leaves, that node's hash is the range's.
  """
  @spec covering_node(range()) :: {0..64, non_neg_integer()}
  def covering_node({a, b}) do
    level = bit_length(b - a - 1)
    {level, a >>> level}
  end

  # ── Bits ──────────────────────────────────────────────────────────────
  #
  # Each takes a non-negative integer, and trailing_zeros a positive one: a caller that
  # broke that would loop forever, so the guards make it raise instead.

  # The largest power of two smaller than n, for n > 1: RFC 9162's k.
  defp split(n), do: 1 <<< (bit_length(n - 1) - 1)

  defp power_of_two?(n), do: (n &&& n - 1) == 0

  # Byte-sized answers, so that a 64-bit size takes a few steps rather than one per bit:
  # these run at every level of every proof.
  @bit_lengths List.to_tuple([0 | for(b <- 1..255, do: length(Integer.digits(b, 2)))])
  @popcounts List.to_tuple(for b <- 0..255, do: Enum.sum(Integer.digits(b, 2)))

  # The number of bits needed to write n: 0 for 0.
  defp bit_length(n) when n > 0xFFFF_FFFF, do: 32 + bit_length(n >>> 32)
  defp bit_length(n) when n > 0xFFFF, do: 16 + bit_length(n >>> 16)
  defp bit_length(n) when n > 0xFF, do: 8 + bit_length(n >>> 8)
  defp bit_length(n) when n >= 0, do: elem(@bit_lengths, n)

  defp popcount(n) when n > 0xFF, do: elem(@popcounts, n &&& 0xFF) + popcount(n >>> 8)
  defp popcount(n) when n >= 0, do: elem(@popcounts, n)

  # n &&& -n keeps only n's lowest set bit.
  defp trailing_zeros(n) when n > 0, do: bit_length(n &&& -n) - 1
end
