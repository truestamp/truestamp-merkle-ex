# Copyright (c) 2025-2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Merkle.TextTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  import Truestamp.Merkle.TestHelpers

  alias Truestamp.Merkle
  alias Truestamp.Merkle.{Generators, RFC9162}

  # 64-character values whose last one or two characters are not lowercase hex: the four
  # characters just outside 0-9 and a-f, whitespace, and a NUL. The bad character comes
  # last, so a check that stops early cannot pass them.
  defp non_hex(hex) do
    for tail <- ["g", "/", ":", "`", "  ", "zz", <<0>>] do
      binary_part(hex, 0, 64 - byte_size(tail)) <> tail
    end
  end

  # A hash's spelling in `encoding`, or a near miss of it: a character replaced, added or
  # dropped, the case changed, the url alphabet, or no padding.
  defp spelling(encoding) do
    gen all(
          hash <- Generators.hash(),
          at <- integer(0..63),
          char <- member_of(~w(A a 0 + / - _ = g G : ` @) ++ [" ", "\n", <<0>>, "é"]),
          change <- member_of([:none, :replace, :insert, :drop, :upcase, :url, :unpadded])
        ) do
      text = Merkle.encode_hash(hash, encoding)
      at = rem(at, byte_size(text))
      <<before::binary-size(^at), this, rest::binary>> = text

      case change do
        :none -> text
        :replace -> before <> char <> rest
        :insert -> before <> char <> <<this>> <> rest
        :drop -> before <> rest
        :upcase -> String.upcase(text)
        :url -> Base.url_encode64(hash)
        :unpadded -> Base.encode64(hash, padding: false)
      end
    end
  end

  # 44 characters near padded base64, the last data character above all: its two unused
  # bits are where a non-canonical spelling hides.
  defp base64_like do
    alphabet = ~c"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=-_ "

    gen all(
          head <- list_of(member_of(alphabet), length: 42),
          last <- member_of(alphabet),
          tail <- member_of([~c"=", ~c"==", ~c"A", ~c"", ~c"=\n"])
        ) do
      List.to_string(head ++ [last] ++ tail)
    end
  end

  # Whether `text` is the one spelling encode_hash/2 writes for some hash.
  defp canonical?(text, :hex) when byte_size(text) == 64,
    do: match?({:ok, _}, Base.decode16(text, case: :lower))

  defp canonical?(text, :base64) when byte_size(text) == 44 do
    case Base.decode64(text) do
      {:ok, <<_::256>> = hash} -> Base.encode64(hash) == text
      _other -> false
    end
  end

  defp canonical?(_text, _encoding), do: false

  property "decode_hash/2 accepts exactly the spellings encode_hash/2 writes" do
    check all(
            encoding <- member_of([:hex, :base64]),
            text <-
              one_of([
                spelling(:hex),
                spelling(:base64),
                base64_like(),
                binary(max_length: 70),
                Generators.junk()
              ]),
            max_runs: 5_000
          ) do
      case Merkle.decode_hash(text, encoding) do
        {:ok, hash} -> assert Merkle.encode_hash(hash, encoding) == text
        {:error, :invalid_hash} -> refute canonical?(text, encoding)
      end
    end
  end

  describe "hex" do
    property "round-trips every hash as 64 lowercase characters" do
      check all(hash <- Generators.hash()) do
        text = Merkle.encode_hash(hash, :hex)
        assert text == Base.encode16(hash, case: :lower)
        assert Merkle.decode_hash(text, :hex) == {:ok, hash}
      end
    end

    test "refuses every other spelling, never normalizing it" do
      hex = Merkle.encode_hash(h("a"), :hex)

      for bad <-
            [
              String.upcase(hex),
              hex <> "\n",
              " " <> hex,
              binary_part(hex, 0, 63),
              binary_part(hex, 0, 62),
              hex <> "ab",
              hex <> hex,
              "0x" <> binary_part(hex, 0, 62),
              "",
              nil,
              :hex,
              h("a")
            ] ++ non_hex(hex) do
        assert Merkle.decode_hash(bad, :hex) == {:error, :invalid_hash}, inspect(bad)
      end
    end
  end

  describe "base64" do
    property "round-trips every hash as 44 characters of padded standard base64" do
      check all(hash <- Generators.hash()) do
        text = Merkle.encode_hash(hash, :base64)
        assert text == Base.encode64(hash)
        assert byte_size(text) == 44
        assert Merkle.decode_hash(text, :base64) == {:ok, hash}
      end
    end

    test "refuses a non-canonical encoding: pad bits that are not zero" do
      # 32 bytes leave 2 bits of the 43rd character unused. Setting either gives another
      # string that Base.decode64/1 decodes to the same bytes; C2SP says to refuse it.
      text = Merkle.encode_hash(:binary.copy(<<0>>, 32), :base64)
      assert text == "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

      for last <- ["B", "C", "D"] do
        bad = binary_part(text, 0, 42) <> last <> "="
        assert {:ok, _same_bytes} = Base.decode64(bad)
        assert Merkle.decode_hash(bad, :base64) == {:error, :invalid_hash}
      end
    end

    test "refuses base64url, missing padding, whitespace and other lengths" do
      # A hash whose standard encoding uses both + and /.
      hash = Base.decode64!("+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/8=")
      text = Merkle.encode_hash(hash, :base64)
      assert text =~ "+" and text =~ "/"

      for bad <- [
            Base.url_encode64(hash),
            Base.url_encode64(hash, padding: false),
            Base.encode64(hash, padding: false),
            text <> "\n",
            " " <> text,
            binary_part(text, 0, 20) <> "\n" <> binary_part(text, 20, 24),
            Base.encode64(binary_part(hash, 0, 31)),
            Base.encode64(hash <> <<0>>),
            Merkle.encode_hash(hash, :hex),
            nil
          ] do
        assert Merkle.decode_hash(bad, :base64) == {:error, :invalid_hash}, inspect(bad)
      end
    end
  end

  test "an unknown encoding raises; a hash that is not 32 bytes does not encode" do
    for encoding <- [:base64url, :raw, "hex", nil] do
      assert_raise FunctionClauseError, fn -> Merkle.decode_hash("x", encoding) end
      assert_raise FunctionClauseError, fn -> Merkle.encode_hash(h("a"), encoding) end
    end

    for bad <- ["short", nil, hex(h("a"))] do
      assert_raise FunctionClauseError, fn -> Merkle.encode_hash(bad, :hex) end
    end
  end

  describe "decode_inclusion_proof/3" do
    setup do
      tree = Merkle.new(RFC9162.leaves(7))
      {:ok, proof} = Merkle.inclusion_proof(tree, 2)
      %{proof: proof}
    end

    test "reads a proof in each encoding into raw hashes", %{proof: proof} do
      assert Merkle.decode_inclusion_proof(proof, :raw) == {:ok, proof}

      for encoding <- [:hex, :base64] do
        text = Merkle.encode_inclusion_proof(proof, encoding)
        assert Merkle.decode_inclusion_proof(text, encoding) == {:ok, proof}

        # The encoding is the caller's to name: the other one is refused, never guessed.
        other = if encoding == :hex, do: :base64, else: :hex
        assert Merkle.decode_inclusion_proof(text, other) == {:error, :invalid_node}
        assert Merkle.decode_inclusion_proof(text, :raw) == {:error, :invalid_node}
      end
    end

    test "keeps only the proof's three keys, of a map or a struct", %{proof: proof} do
      assert Merkle.decode_inclusion_proof(Map.put(proof, :note, "x"), :raw) == {:ok, proof}
      assert Merkle.decode_inclusion_proof(as_struct(proof), :raw) == {:ok, proof}

      text = Merkle.encode_inclusion_proof(proof, :hex)
      assert Merkle.decode_inclusion_proof(as_struct(text), :hex) == {:ok, proof}
      assert Merkle.encode_inclusion_proof(as_struct(proof), :hex) == text
    end

    test "checks in verification's order, the length before any node", %{proof: proof} do
      assert Merkle.decode_inclusion_proof(%{proof | inclusion_path: [:x]}, :hex) ==
               {:error, :wrong_path_length}

      assert Merkle.decode_inclusion_proof(%{proof | leaf_index: 7}, :hex) ==
               {:error, :index_out_of_range}

      assert Merkle.decode_inclusion_proof(proof, :raw, max_path_length: 2) ==
               {:error, :path_too_long}

      # A decoded JSON object's string keys are not the proof's.
      json = %{"leaf_index" => 2, "tree_size" => 7, "inclusion_path" => []}
      assert Merkle.decode_inclusion_proof(json, :hex) == {:error, :invalid_proof}
      assert Merkle.decode_inclusion_proof(nil, :hex) == {:error, :invalid_proof}
    end

    test "raises for an unknown encoding or invalid options", %{proof: proof} do
      for bad <- [:base64url, nil, "hex", [encoding: :hex]] do
        assert_raise FunctionClauseError, fn -> Merkle.decode_inclusion_proof(proof, bad) end
      end

      for bad <- [[encoding: :hex], [max_path_length: 65], [max_steps: 3], :hex, %{}] do
        assert_raise ArgumentError, fn -> Merkle.decode_inclusion_proof(proof, :raw, bad) end
      end
    end
  end

  describe "encode_inclusion_proof/2 and encode_consistency_proof/2" do
    property "decoding what they write gives back the proof, in either encoding" do
      check all(
              leaves <- Generators.leaves(70, 2),
              m <- integer(1..70),
              encoding <- member_of([:hex, :base64])
            ) do
        n = length(leaves)
        m = min(m, n)
        tree = Merkle.new(leaves)

        {:ok, inclusion} = Merkle.inclusion_proof(tree, m - 1)
        text = Merkle.encode_inclusion_proof(inclusion, encoding)

        assert text.inclusion_path ==
                 Enum.map(inclusion.inclusion_path, &Merkle.encode_hash(&1, encoding))

        assert Merkle.decode_inclusion_proof(text, encoding) == {:ok, inclusion}

        {:ok, consistency} = Merkle.consistency_proof(tree, m, n)
        text = Merkle.encode_consistency_proof(consistency, encoding)
        assert Merkle.decode_consistency_proof(text, encoding) == {:ok, consistency}
      end
    end

    test "the longest proofs, of 64 and 65 nodes between 64-bit sizes, round-trip in every form" do
      source = &RFC9162.periodic_subtree/1
      max = max_size()
      {:ok, inclusion} = Merkle.inclusion_proof(source, 0, max)
      {:ok, consistency} = Merkle.consistency_proof(source, Bitwise.bsl(1, 63) - 1, max)
      assert {length(inclusion.inclusion_path), length(consistency.consistency_path)} == {64, 65}

      for encoding <- [:hex, :base64] do
        text = Merkle.encode_inclusion_proof(inclusion, encoding)
        assert Merkle.decode_inclusion_proof(text, encoding) == {:ok, inclusion}
        text = Merkle.encode_consistency_proof(consistency, encoding)
        assert Merkle.decode_consistency_proof(text, encoding) == {:ok, consistency}
      end

      binary = Merkle.inclusion_proof_to_binary(inclusion)
      assert Merkle.inclusion_proof_from_binary(binary) == {:ok, inclusion}
      binary = Merkle.consistency_proof_to_binary(consistency)
      assert Merkle.consistency_proof_from_binary(binary) == {:ok, consistency}
    end

    test "raise as the binary encoders do: ArgumentError for bad values, FunctionClauseError for the wrong types" do
      for bad <- [
            %{leaf_index: 1, tree_size: 1, inclusion_path: []},
            %{leaf_index: 0, tree_size: 2, inclusion_path: [Merkle.encode_hash(h("a"), :hex)]}
          ] do
        assert_raise ArgumentError, ~r/invalid inclusion proof/, fn ->
          Merkle.encode_inclusion_proof(bad, :hex)
        end
      end

      assert_raise ArgumentError, ~r/invalid consistency proof/, fn ->
        Merkle.encode_consistency_proof(
          %{tree_size_1: 0, tree_size_2: 1, consistency_path: []},
          :base64
        )
      end

      for bad <- [nil, %{}, %{leaf_index: 0, tree_size: 1, path: []}] do
        assert_raise FunctionClauseError, fn -> Merkle.encode_inclusion_proof(bad, :hex) end
        assert_raise FunctionClauseError, fn -> Merkle.encode_consistency_proof(bad, :hex) end
      end

      proof = %{leaf_index: 0, tree_size: 1, inclusion_path: [], note: "kept out"}
      assert Merkle.encode_inclusion_proof(proof, :hex) == Map.delete(proof, :note)
      consistency = %{tree_size_1: 1, tree_size_2: 1, consistency_path: []}

      for encoding <- [:raw, :base64url, nil] do
        assert_raise FunctionClauseError, fn -> Merkle.encode_inclusion_proof(proof, encoding) end

        assert_raise FunctionClauseError, fn ->
          Merkle.encode_consistency_proof(consistency, encoding)
        end
      end
    end
  end

  describe "decode_consistency_proof/3" do
    test "reads a proof in each encoding, and checks it in verification's order" do
      tree = Merkle.new(RFC9162.leaves(7))
      {:ok, proof} = Merkle.consistency_proof(tree, 3, 7)
      assert Merkle.decode_consistency_proof(proof, :raw) == {:ok, proof}

      for encoding <- [:hex, :base64] do
        text = Merkle.encode_consistency_proof(proof, encoding)
        assert Merkle.decode_consistency_proof(text, encoding) == {:ok, proof}
      end

      # Of a struct carrying the proof's keys, as of the map it is.
      assert Merkle.decode_consistency_proof(as_struct(proof), :raw) == {:ok, proof}

      assert Merkle.decode_consistency_proof(%{proof | tree_size_1: 0}, :raw) ==
               {:error, :size_out_of_range}

      assert Merkle.decode_consistency_proof(%{proof | consistency_path: [:x]}, :raw) ==
               {:error, :wrong_path_length}

      assert Merkle.decode_consistency_proof(proof, :raw, max_path_length: 1) ==
               {:error, :path_too_long}

      assert Merkle.decode_consistency_proof(%{proof | tree_size_2: "7"}, :raw) ==
               {:error, :invalid_proof}

      assert_raise ArgumentError, fn ->
        Merkle.decode_consistency_proof(proof, :raw, max_path_length: 66)
      end

      for bad <- [:base64url, nil] do
        assert_raise FunctionClauseError, fn -> Merkle.decode_consistency_proof(proof, bad) end
      end
    end
  end

  property "a parsed proof's path is the input's, spelled in the encoding named, and no other" do
    check all(
            index <- integer(0..300),
            extra <- integer(1..300),
            encoding <- member_of([:raw, :hex, :base64]),
            near <-
              one_of([spelling(:hex), spelling(:base64), binary(length: 32), Generators.junk()]),
            at <- integer(0..64),
            max_runs: 1_000
          ) do
      size = index + extra
      nodes = for i <- 1..RFC9162.inclusion_length(index, size)//1, do: h("node #{i}")
      spell = if encoding == :raw, do: & &1, else: &Merkle.encode_hash(&1, encoding)
      text = Enum.map(nodes, spell)
      proof = %{leaf_index: index, tree_size: size, inclusion_path: text}

      assert Merkle.decode_inclusion_proof(proof, encoding) ==
               {:ok, %{proof | inclusion_path: nodes}}

      if nodes != [] do
        altered = %{proof | inclusion_path: List.replace_at(text, rem(at, length(nodes)), near)}

        case Merkle.decode_inclusion_proof(altered, encoding) do
          {:ok, parsed} -> assert Enum.map(parsed.inclusion_path, spell) == altered.inclusion_path
          {:error, reason} -> assert reason == :invalid_node
        end
      end
    end
  end

  property "parsing never raises on anything a stranger sends, and refuses only for a documented reason" do
    inclusion_errors = documented(:inclusion_decode_error)
    consistency_errors = documented(:consistency_decode_error)
    size = one_of([Generators.uint64(), Generators.junk()])

    path =
      one_of([
        list_of(one_of([spelling(:hex), spelling(:base64), Generators.hash()]), max_length: 66),
        Generators.junk()
      ])

    check all(
            inclusion <-
              one_of([
                Generators.junk(),
                fixed_map(%{leaf_index: size, tree_size: size, inclusion_path: path})
              ]),
            consistency <-
              one_of([
                Generators.junk(),
                fixed_map(%{tree_size_1: size, tree_size_2: size, consistency_path: path})
              ]),
            encoding <- member_of([:raw, :hex, :base64]),
            max_runs: 2_000
          ) do
      # A proof read keeps its index and sizes, and only its three keys.
      case Merkle.decode_inclusion_proof(inclusion, encoding) do
        {:ok, proof} ->
          assert Map.delete(proof, :inclusion_path) ==
                   Map.take(inclusion, [:leaf_index, :tree_size])

        {:error, reason} ->
          assert reason in inclusion_errors
      end

      case Merkle.decode_consistency_proof(consistency, encoding) do
        {:ok, proof} ->
          assert Map.delete(proof, :consistency_path) ==
                   Map.take(consistency, [:tree_size_1, :tree_size_2])

        {:error, reason} ->
          assert reason in consistency_errors
      end
    end
  end
end
