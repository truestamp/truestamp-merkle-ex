# Copyright (c) 2025-2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Merkle.Text do
  @moduledoc false

  # A hash's text spellings, each with exactly one form: lowercase hex (64 characters) and
  # padded standard base64 (44 characters, RFC 4648 section 4), refused unless it is the
  # one form, never normalized.
  #
  # Hex must be exactly 64 bytes, so a trailing newline or any extra byte fails
  # (a regex ending in `$` would accept one trailing newline), and Base.decode16/2 in
  # lowercase mode refuses uppercase and every byte outside 0-9 and a-f in the same pass.
  #
  # Base64 must be canonical. That is C2SP's rule (decoders "MUST reject non-canonical
  # encodings"), and Base.decode64/1 alone does not enforce it: it decodes "AB==" to <<0>>,
  # ignoring pad bits that the canonical form sets to zero. 32 bytes are 43 characters and
  # one "=": 258 bits, of which the 43rd character's last 2 are padding. So the 43rd must
  # be a character whose value is a multiple of 4, the 44th "=", and the rest must decode.

  @hex_chars 64
  @base64_chars 44
  @base64_last ~c"AEIMQUYcgkosw048"

  @doc "A 32-byte hash spelled in `encoding`."
  @spec encode(<<_::256>>, :hex | :base64) :: String.t()
  def encode(hash, :hex), do: Base.encode16(hash, case: :lower)
  def encode(hash, :base64), do: Base.encode64(hash)

  @doc "A hash's 32 bytes from its one spelling in `encoding`, or `:error`."
  @spec decode(term(), :hex | :base64) :: {:ok, <<_::256>>} | :error
  def decode(<<hex::binary-size(@hex_chars)>>, :hex), do: Base.decode16(hex, case: :lower)

  def decode(<<_::binary-size(@base64_chars - 2), last, ?=>> = base64, :base64)
      when last in @base64_last,
      do: Base.decode64(base64)

  def decode(_not_one_spelling, _encoding), do: :error
end
