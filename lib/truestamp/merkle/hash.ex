# Copyright (c) 2025-2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Merkle.Hash do
  @moduledoc false

  # RFC 9162 section 2.1.1's hashing, with its domain separation: a leaf is
  # SHA-256(0x00 || data) over leaf data of any length, a node is
  # SHA-256(0x01 || left || right) over two 32-byte hashes, and the empty tree's root is
  # SHA-256 of zero bytes. These are transparency-dev/merkle's rfc6962.DefaultHasher
  # HashLeaf, HashChildren and EmptyRoot.
  #
  # Each hash is taken over one binary: :crypto.hash/2 flattens iodata into a binary
  # first, so building the binary here does the same work one call sooner.

  @empty_root :crypto.hash(:sha256, <<>>)

  @doc "The root of the empty tree: SHA-256 of zero bytes, RFC 9162's `MTH({})`."
  @spec empty_root() :: <<_::256>>
  def empty_root, do: @empty_root

  @doc "The leaf hash of leaf data of any length: SHA-256(0x00 || data)."
  @spec leaf(binary()) :: <<_::256>>
  def leaf(data), do: :crypto.hash(:sha256, <<0x00, data::binary>>)

  @doc "The hash of a node over its children's hashes: SHA-256(0x01 || left || right)."
  @spec node(<<_::256>>, <<_::256>>) :: <<_::256>>
  def node(left, right), do: :crypto.hash(:sha256, <<0x01, left::binary, right::binary>>)

  @doc "Whether a term is a hash: a binary of exactly 32 bytes."
  defguard hash?(term) when is_binary(term) and byte_size(term) == 32
end
