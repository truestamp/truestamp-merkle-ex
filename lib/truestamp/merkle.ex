# Copyright (c) 2025-2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Merkle do
  @moduledoc """
  RFC 9162 Merkle trees, inclusion proofs and consistency proofs, in pure Elixir.

  The trees are RFC 9162 section 2.1's, the ones Certificate Transparency, Go's checksum
  database and every C2SP tlog-tiles log (Tessera's among them) build. The library follows
  [transparency-dev/merkle][tdm], the Go module Tessera uses, and its tests hold it to that
  module's answers, to Tessera's own proof builder reading tiles, to five more Go
  implementations, and to proofs from production logs ([`vectors/interop/`][interop]).

  ## Quick start

      iex> tree = Truestamp.Merkle.new(["a", "b", "c"])
      iex> {3, root} = head = Truestamp.Merkle.tree_head(tree)
      iex> Truestamp.Merkle.encode_hash(root, :hex)
      "36642e73c2540ab121e3a6bf9545b0a24982cd830eb13d3cd19de3ce6c021ec1"
      iex> {:ok, proof} = Truestamp.Merkle.inclusion_proof(tree, 2)
      iex> Truestamp.Merkle.verify_inclusion("c", proof, head)
      true
      iex> {:ok, old_root} = Truestamp.Merkle.root(tree, 2)
      iex> {:ok, consistency} = Truestamp.Merkle.consistency_proof(tree, 2, 3)
      iex> Truestamp.Merkle.verify_consistency({2, old_root}, consistency, head)
      true

  ## Which function

  | To | Use |
  | --- | --- |
  | build a tree, and publish its head | `new/1`, or `from_leaf_hashes/1` for leaf hashes you computed; `tree_head/1` |
  | prove a leaf is in a tree | `inclusion_proof/2`, or `inclusion_proof/3` at a smaller size or from tiles |
  | prove a tree extends an older one | `root/2` for the older root, then `consistency_proof/3` |
  | prove from a log's tiles | `inclusion_subtrees/2`, `consistency_subtrees/2` or `root_subtrees/1`, fetch those hashes, then the proof functions or `root/2` with a function source |
  | check a proof against a tree head you trust | `verify_inclusion/4`, `verify_consistency/4` |
  | learn why a proof fails | `root_from_inclusion_proof/3`, `root_from_consistency_proof/3` |
  | spell a proof's hashes as text, and read it back | `encode_inclusion_proof/2`, `decode_inclusion_proof/3`, and the consistency pair |
  | store a proof, and read it back | `inclusion_proof_to_binary/1`, `inclusion_proof_from_binary/1`, and the consistency pair |
  | spell a hash as text, and read it back | `encode_hash/2`, `decode_hash/2` |
  | hash a leaf or a node yourself | `leaf_hash/1`, `node_hash/2`, `empty_root/0` |

  ## Leaves, hashes and order

  - **Leaf data** is any binary, of any length, the empty one included. Its leaf hash is
    `SHA-256(0x00 || data)`. A node's hash is `SHA-256(0x01 || left || right)`, and the
    empty tree's root is `SHA-256("")`. The prefixes keep the two domains apart, so a node
    can never be presented as a leaf.
  - **Every hash is 32 raw bytes**: leaf hashes, nodes, roots and every node of a path. Text
    spellings exist only at the edge, in `encode_hash/2`, `decode_hash/2`,
    `encode_inclusion_proof/2`, `decode_inclusion_proof/3`, `encode_consistency_proof/2` and
    `decode_consistency_proof/3`, and the caller always names the encoding.
  - **Leaves are in index order.** Leaf `i` is the `i`th element given. The library never
    sorts: a caller that wants a canonical order sorts before building.
  - A tree of `n > 1` leaves splits at the largest power of two below `n`: no padding, no
    filler leaves.

  ## Sources

  Proofs and roots are computed from a *source* of perfect-subtree hashes. A perfect
  subtree `{level, index}` covers the `2^level` leaves from `index * 2^level`. It is
  transparency-dev/merkle's `compact.NodeID`. Its level is the tree's, counted from the
  leaves: a tlog-tiles tile level is eight of these. A source is either:

  - a tree built by `new/1` or `from_leaf_hashes/1`, which serves any size up to its own;
    or
  - a function from `{level, index}` to that subtree's hash, the bare 32 bytes, such as one
    that reads a log's tiles. It is asked only for subtrees inside the size requested.

  A perfect subtree's hash never changes as a tree grows, so a source for a larger tree
  serves every smaller one. `inclusion_subtrees/2` and `consistency_subtrees/2` list the
  subtrees a proof is made from, in transparency-dev/merkle's `Nodes.IDs` order, and
  `root_subtrees/1` those a root is made from, so a reader can fetch them first.

  A function source's answer is taken as given. Anything but 32 bytes, `nil` for a hash it
  lacks included, gives `{:error, :invalid_subtree_hash}`, and whatever it raises
  propagates. A proof built from fetched hashes is only as right as they are: verify it
  against a tree head you trust, never against a root computed from the same source.

  ## Proofs and tree heads

  An inclusion proof is a map:

      %{leaf_index: index, tree_size: size, inclusion_path: [hash, ...]}

  A consistency proof is:

      %{tree_size_1: old_size, tree_size_2: new_size, consistency_path: [hash, ...]}

  The field names are RFC 9162's (sections 4.12 and 4.11). Paths run bottom to top and
  carry no left or right markers. The verifier derives each node's side from the index and
  sizes, which also fix the path's length.

  A *tree head* is `{tree_size, root}`: a tree's size and root, as a log's signed
  checkpoint states them. `verify_inclusion/4` and `verify_consistency/4` take the tree
  heads you trust, and check a proof's sizes against them as well as its roots. The sizes
  matter because a root commits to its tree's size but no verifier can read the size out
  of it: most inclusion proofs still reach their root with `tree_size` raised by one, and
  a consistency proof into a 255-leaf tree still reaches the same root claiming 256.

  ## Edge cases

  - **Inclusion** needs `leaf_index < tree_size`, so a tree of size 0 has no inclusion
    proofs. A one-leaf tree's path is empty.
  - **Consistency** needs `0 < tree_size_1 <= tree_size_2`, as RFC 9162 section 2.1.4
    does, and transparency-dev/merkle since its unreleased 2026 head (v0.0.2, its latest
    tag, accepts an empty proof from size 0 against any roots). A proof from size 0 is
    refused (`:size_out_of_range`): every tree extends the empty one, so handle an old size
    of 0 before calling here. C2SP tlog-witness's rule, an empty proof from size 0, is such
    a rule; a witness also caps a proof at 63 lines (`max_path_length: 63`).
  - **Equal sizes** take an empty path, and verify only when the two roots are equal (RFC
    9162 section 5.3).
  - **An old size that is a power of two** is a perfect subtree of the new tree. Its root
    is the proof's first node, so the proof omits it and the verifier supplies the old root
    (section 2.1.4.2).
  - **Lengths.** An inclusion path is at most 64 nodes and a consistency path at most 65,
    for tree sizes up to 2^64 - 1, the largest a proof may state. A consistency path
    reaches 65 nodes, for example, from 2^63 - 1 leaves to 2^64 - 1. `:max_path_length`
    lowers either cap.

  ## Untrusted input and errors

  The verifiers, `root_from_*`, `decode_*` and `*_from_binary/1` never raise on what a
  stranger can send: a leaf, a proof, a hash's text or a binary form. Each checks shapes,
  ranges and the path's length before decoding or hashing a single node, so the work a
  stranger can ask for is bounded by the length the sizes fix, and returns `false` or the
  first check that failed.

  A tree head, and the old root `root_from_consistency_proof/3` starts from, come from you.
  Their types are checked in the function head, like any other argument's: a head that is
  not a tuple of an integer and a binary raises. A root that is not 32 bytes, or a size out
  of range, is a value, and is refused.

  The generators (`inclusion_proof/3`, `consistency_proof/3`, `root/2` and the
  `*_subtrees` functions) take an index and sizes that may come from a request, and return
  `{:error, reason}` for any integer out of range.

  Everything else is a programming error, and raises. An argument of the wrong type, or an
  encoding a function does not take, raises `FunctionClauseError`, which the compiler often
  reports first. An unknown option, a `:max_path_length` out of range, and values that are
  not well formed given to `new/1`, `from_leaf_hashes/1`, `encode_inclusion_proof/2`,
  `encode_consistency_proof/2` or the `*_to_binary/1` encoders raise `ArgumentError`.

  [`SECURITY.md`](SECURITY.md) says what each proof does and does not attest.

  [tdm]: https://github.com/transparency-dev/merkle
  [interop]: https://github.com/truestamp/truestamp-merkle-ex/tree/main/vectors/interop
  """
  @moduledoc groups: [
               %{title: "Building trees", description: "Trees over leaf data or leaf hashes."},
               %{
                 title: "Generating proofs",
                 description: "Proofs and roots from a tree or from a log's tiles."
               },
               %{
                 title: "Verifying proofs",
                 description: "Check a proof against tree heads you trust."
               },
               %{
                 title: "Reading and storing proofs",
                 description: "Proofs whose hashes are text, and each proof's binary form."
               },
               %{title: "Hashes", description: "RFC 9162's hashes, and their text spellings."}
             ]

  require Truestamp.Merkle.Hash

  alias __MODULE__.{Codec, Hash, Parse, Prove, Shape, Text, Tree, Verify}

  @derive {Inspect, only: [:size, :root]}
  defstruct [:size, :levels, :root]

  @typedoc """
  A tree built by `new/1` or `from_leaf_hashes/1`. Its fields are internal: read it with
  `size/1` and `tree_head/1`, and use it as a source.
  """
  @opaque t :: %__MODULE__{size: non_neg_integer(), levels: tuple(), root: hash()}

  @typedoc "A SHA-256 hash: 32 raw bytes."
  @type hash :: <<_::256>>

  @typedoc "A perfect subtree, `{level, index}`: the `2^level` leaves from `index * 2^level`."
  @type subtree :: {0..63, non_neg_integer()}

  @typedoc """
  Where proofs and roots come from: a tree, or a function from a subtree to its hash (the
  bare 32 bytes). See "Sources" in the module documentation.
  """
  @type source :: t() | (subtree() -> hash())

  @typedoc """
  A tree's size and root, as a log's signed checkpoint states them. Take both from where
  you trust them.
  """
  @type tree_head :: {non_neg_integer(), hash()}

  @typedoc "A leaf to verify: its data, or `{:leaf_hash, hash}` for a leaf hash you computed."
  @type leaf :: binary() | {:leaf_hash, hash()}

  @typedoc "An RFC 9162 inclusion proof. The path runs bottom to top."
  @type inclusion_proof :: %{
          leaf_index: non_neg_integer(),
          tree_size: pos_integer(),
          inclusion_path: [hash()]
        }

  @typedoc "An RFC 9162 consistency proof from `tree_size_1` leaves to `tree_size_2`."
  @type consistency_proof :: %{
          tree_size_1: pos_integer(),
          tree_size_2: pos_integer(),
          consistency_path: [hash()]
        }

  @typedoc "How a hash is spelled as text: lowercase hex, or padded standard base64."
  @type text_encoding :: :hex | :base64

  @typedoc """
  How a proof's nodes are spelled when decoding: as text, or `:raw`, 32-byte binaries
  checked as they are.
  """
  @type encoding :: :raw | text_encoding()

  @typedoc "An inclusion proof whose nodes are spelled as text, for a format such as JSON."
  @type inclusion_proof_text :: %{
          leaf_index: non_neg_integer(),
          tree_size: pos_integer(),
          inclusion_path: [String.t()]
        }

  @typedoc "A consistency proof whose nodes are spelled as text."
  @type consistency_proof_text :: %{
          tree_size_1: pos_integer(),
          tree_size_2: pos_integer(),
          consistency_path: [String.t()]
        }

  @typedoc "An option of the verifiers and decoders: the longest path accepted."
  @type option :: {:max_path_length, non_neg_integer()}

  @typedoc "Why `decode_inclusion_proof/3` refused a proof, in the order it checks."
  @type inclusion_decode_error ::
          :invalid_proof
          | :index_out_of_range
          | :path_too_long
          | :wrong_path_length
          | :invalid_node

  @typedoc "Why `root_from_inclusion_proof/3` refused a leaf and proof, in the order it checks."
  @type inclusion_error :: :invalid_leaf | inclusion_decode_error()

  @typedoc "Why `decode_consistency_proof/3` refused a proof, in the order it checks."
  @type consistency_decode_error ::
          :invalid_proof
          | :size_out_of_range
          | :path_too_long
          | :wrong_path_length
          | :invalid_node

  @typedoc "Why `root_from_consistency_proof/3` refused an old root and proof, in the order it checks."
  @type consistency_error :: :invalid_root | consistency_decode_error() | :old_root_mismatch

  @typedoc "Why `inclusion_proof_from_binary/1` refused a binary."
  @type inclusion_binary_error :: :invalid_binary | :wrong_length | :index_out_of_range

  @typedoc "Why `consistency_proof_from_binary/1` refused a binary."
  @type consistency_binary_error :: :invalid_binary | :wrong_length | :size_out_of_range

  # The same reasons as lists, for the guards that rebuild an internal module's result so
  # the type checker sees exactly these.
  @inclusion_decode_errors [
    :invalid_proof,
    :index_out_of_range,
    :path_too_long,
    :wrong_path_length,
    :invalid_node
  ]
  @inclusion_errors [:invalid_leaf | @inclusion_decode_errors]
  @consistency_decode_errors [
    :invalid_proof,
    :size_out_of_range,
    :path_too_long,
    :wrong_path_length,
    :invalid_node
  ]
  @consistency_errors [:invalid_root, :old_root_mismatch | @consistency_decode_errors]

  defguardp source?(term) when is_struct(term, __MODULE__) or is_function(term, 1)

  # A tree head's types, `{integer, binary}`, which a verifier checks in its function head.
  # Its values (a root of 32 bytes, a size in range) are checked with the proof's.
  defguardp tree_head?(term)
            when is_tuple(term) and tuple_size(term) == 2 and is_integer(elem(term, 0)) and
                   is_binary(elem(term, 1))

  # ── Hashes ────────────────────────────────────────────────────────────

  @doc """
  The leaf hash of leaf data of any length: `SHA-256(0x00 || data)`.

  This is transparency-dev/merkle's `rfc6962.DefaultHasher.HashLeaf`, and the leaf hash of
  every entry in a tlog-tiles log. Raises `FunctionClauseError` if `data` is not a binary.

  ## Examples

      iex> Truestamp.Merkle.leaf_hash("") |> Truestamp.Merkle.encode_hash(:hex)
      "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"

  """
  @doc group: "Hashes"
  @spec leaf_hash(binary()) :: hash()
  def leaf_hash(data) when is_binary(data), do: hash!(Hash.leaf(data))

  @doc """
  The hash of a node from its children's hashes, each 32 bytes:
  `SHA-256(0x01 || left || right)`. Raises `FunctionClauseError` unless both are 32-byte
  binaries.

  ## Examples

      iex> left = Truestamp.Merkle.leaf_hash("a")
      iex> right = Truestamp.Merkle.leaf_hash("b")
      iex> Truestamp.Merkle.tree_head(Truestamp.Merkle.new(["a", "b"])) == {2, Truestamp.Merkle.node_hash(left, right)}
      true

  """
  @doc group: "Hashes"
  @spec node_hash(hash(), hash()) :: hash()
  def node_hash(left, right) when Hash.hash?(left) and Hash.hash?(right),
    do: hash!(Hash.node(left, right))

  @doc """
  The root of the empty tree: `SHA-256("")`.

  ## Examples

      iex> Truestamp.Merkle.empty_root() |> Truestamp.Merkle.encode_hash(:hex)
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

  """
  @doc group: "Hashes"
  @spec empty_root() :: hash()
  def empty_root, do: hash!(Hash.empty_root())

  # Rebuilds an internal module's hash so the type checker sees a binary.
  defp hash!(<<_::256>> = hash), do: hash

  @doc """
  A hash spelled as text: `:hex`, 64 lowercase characters, or `:base64`, 44 characters of
  padded standard base64 (RFC 4648 section 4). `decode_hash/2` is the inverse. Raises
  `FunctionClauseError` for a hash that is not 32 bytes, or another encoding.

  ## Examples

      iex> Truestamp.Merkle.encode_hash(Truestamp.Merkle.empty_root(), :base64)
      "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="

  """
  @doc group: "Hashes"
  @spec encode_hash(hash(), text_encoding()) :: String.t()
  def encode_hash(hash, encoding) when Hash.hash?(hash) and encoding in [:hex, :base64] do
    case Text.encode(hash, encoding) do
      text when is_binary(text) -> text
    end
  end

  @doc """
  A hash's 32 bytes from its one spelling in `encoding`, `:hex` or `:base64`. Never raises
  on `text`.

  `:hex` takes exactly 64 lowercase hex characters: uppercase, whitespace and a trailing
  newline are refused. `:base64` takes exactly the 44 characters `encode_hash/2` writes:
  padded standard base64 whose unused bits are zero, as C2SP requires. A value in another
  spelling, base64url included, is refused, never normalized: one hash has one spelling
  per encoding.

  Returns `{:error, :invalid_hash}` for anything else.

  ## Examples

      iex> Truestamp.Merkle.decode_hash("47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=", :base64) == {:ok, Truestamp.Merkle.empty_root()}
      true
      iex> Truestamp.Merkle.decode_hash("E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855", :hex)
      {:error, :invalid_hash}

  """
  @doc group: "Hashes"
  @spec decode_hash(term(), text_encoding()) :: {:ok, hash()} | {:error, :invalid_hash}
  def decode_hash(text, encoding) when encoding in [:hex, :base64] do
    case Text.decode(text, encoding) do
      {:ok, <<_::256>> = hash} -> {:ok, hash}
      _not_one_spelling -> {:error, :invalid_hash}
    end
  end

  # ── Building trees ────────────────────────────────────────────────────

  @doc """
  Builds the tree over a list of leaf data, in index order: leaf `i` is the `i`th element.

  Each leaf is any binary. Raises `ArgumentError` for anything that is not a proper list
  of binaries. Building needs memory for every level of the tree, about 110 bytes a leaf,
  so build trees from input you control.

  ## Examples

      iex> tree = Truestamp.Merkle.new(["a", "b"])
      iex> Truestamp.Merkle.size(tree)
      2
      iex> Truestamp.Merkle.tree_head(Truestamp.Merkle.new([])) == {0, Truestamp.Merkle.empty_root()}
      true

  """
  @doc group: "Building trees"
  @spec new([binary()]) :: t()
  def new(leaf_data) do
    leaf_data
    |> elements!("leaf data", &is_binary/1, "a binary")
    |> Enum.map(&Hash.leaf/1)
    |> build()
  end

  @doc """
  Builds the tree over a list of leaf hashes, in index order, such as the leaf hashes a
  log's level-0 tiles hold. Raises `ArgumentError` for anything that is not a proper list
  of 32-byte binaries.

  The hashes are taken as leaf hashes, so nothing here applies the `0x00` prefix: build
  from hashes you computed with `leaf_hash/1`, or that a party you trust computed.

  ## Examples

      iex> hashes = Enum.map(["a", "b", "c"], &Truestamp.Merkle.leaf_hash/1)
      iex> tree = Truestamp.Merkle.from_leaf_hashes(hashes)
      iex> Truestamp.Merkle.tree_head(tree) == Truestamp.Merkle.tree_head(Truestamp.Merkle.new(["a", "b", "c"]))
      true
      iex> {:ok, proof} = Truestamp.Merkle.inclusion_proof(tree, 2)
      iex> Truestamp.Merkle.verify_inclusion({:leaf_hash, Enum.at(hashes, 2)}, proof, Truestamp.Merkle.tree_head(tree))
      true

  """
  @doc group: "Building trees"
  @spec from_leaf_hashes([hash()]) :: t()
  def from_leaf_hashes(leaf_hashes) do
    leaf_hashes
    |> elements!("leaf hashes", &Hash.hash?/1, "a 32-byte binary")
    |> build()
  end

  defp build(leaf_hashes) do
    %{size: size, levels: levels, root: root} = Tree.build(leaf_hashes)
    %__MODULE__{size: size, levels: levels, root: root}
  end

  defp elements!(list, what, valid?, expected) do
    if not is_list(list) or List.improper?(list) do
      raise ArgumentError, "#{what} must be a list, got: #{inspect(list, limit: 10)}"
    end

    case Enum.find_index(list, &(not valid?.(&1))) do
      nil ->
        list

      index ->
        raise ArgumentError,
              "#{what} at index #{index} must be #{expected}, got: #{inspect(Enum.at(list, index), limit: 10)}"
    end
  end

  @doc "The number of leaves in a tree."
  @doc group: "Building trees"
  @spec size(t()) :: non_neg_integer()
  def size(%__MODULE__{size: size}) when is_integer(size), do: size

  @doc """
  A tree's head, `{size, root}`: what a log publishes, and what `verify_inclusion/4` and
  `verify_consistency/4` take. `root/2` gives the root at a smaller size, or from a
  function source.

  ## Examples

      iex> Truestamp.Merkle.tree_head(Truestamp.Merkle.new(["a"])) == {1, Truestamp.Merkle.leaf_hash("a")}
      true

  """
  @doc group: "Building trees"
  @spec tree_head(t()) :: tree_head()
  def tree_head(%__MODULE__{size: size, root: root}) when is_integer(size) and is_binary(root),
    do: {size, root}

  # ── Generating proofs ─────────────────────────────────────────────────

  @doc """
  The root of the tree of the first `size` leaves, from any source.

  For a tree, `size` may be anything up to its own size: the old root a consistency proof
  starts from. A function source serves any size up to 2^64 - 1, and is asked for exactly
  the subtrees `root_subtrees/1` lists. Size 0 gives the empty root.

  Returns `{:error, :size_out_of_range}` for a size the source cannot serve, and
  `{:error, :invalid_subtree_hash}` if a function source returns anything but 32 bytes.
  Whatever a function source raises propagates.

  ## Examples

      iex> tree = Truestamp.Merkle.new(["a", "b", "c"])
      iex> Truestamp.Merkle.root(tree, 1) == {:ok, Truestamp.Merkle.leaf_hash("a")}
      true
      iex> Truestamp.Merkle.root(tree, 4)
      {:error, :size_out_of_range}

  """
  @doc group: "Generating proofs"
  @spec root(source(), integer()) ::
          {:ok, hash()} | {:error, :size_out_of_range | :invalid_subtree_hash}
  def root(source, size) when source?(source) and is_integer(size) do
    case Prove.root(source(source), size) do
      {:ok, <<_::256>> = root} ->
        {:ok, root}

      {:error, reason} when reason in [:size_out_of_range, :invalid_subtree_hash] ->
        {:error, reason}
    end
  end

  @doc """
  The inclusion proof of the leaf at `index` in a tree, at the tree's own size. Takes only
  a tree. Returns `{:error, :index_out_of_range}` unless `0 <= index < size(tree)`.
  `inclusion_proof/3` documents the proof.
  """
  @doc group: "Generating proofs"
  @spec inclusion_proof(t(), integer()) ::
          {:ok, inclusion_proof()} | {:error, :index_out_of_range}
  def inclusion_proof(%__MODULE__{size: size} = tree, index) when is_integer(index) do
    case inclusion_proof(tree, index, size) do
      {:ok, proof} -> {:ok, proof}
      {:error, :index_out_of_range} -> {:error, :index_out_of_range}
    end
  end

  @doc """
  The inclusion proof of the leaf at `index` in the tree of `size` leaves (RFC 9162,
  section 2.1.3.1), from any source.

  Returns `{:error, :size_out_of_range}` for a size the source cannot serve, checked first,
  then `{:error, :index_out_of_range}` unless `0 <= index < size`, and
  `{:error, :invalid_subtree_hash}` if a function source returns anything but 32 bytes.
  Whatever a function source raises propagates.

  ## Examples

      iex> tree = Truestamp.Merkle.new(["a", "b", "c"])
      iex> {:ok, proof} = Truestamp.Merkle.inclusion_proof(tree, 0, 3)
      iex> Truestamp.Merkle.encode_inclusion_proof(proof, :hex)
      %{leaf_index: 0, tree_size: 3, inclusion_path: ["57eb35615d47f34ec714cacdf5fd74608a5e8e102724e80b24b287c0c27b6a31", "597fcb31282d34654c200d3418fca5705c648ebf326ec73d8ddef11841f876d8"]}
      iex> Truestamp.Merkle.inclusion_proof(tree, 3, 3)
      {:error, :index_out_of_range}

  From a function source, here one that builds each subtree from the leaves:

      iex> leaves = ["a", "b", "c"]
      iex> source = fn {level, index} ->
      ...>   subtree = leaves |> Enum.slice(index * 2 ** level, 2 ** level) |> Truestamp.Merkle.new()
      ...>   {_size, root} = Truestamp.Merkle.tree_head(subtree)
      ...>   root
      ...> end
      iex> {:ok, proof} = Truestamp.Merkle.inclusion_proof(source, 0, 3)
      iex> Truestamp.Merkle.verify_inclusion("a", proof, Truestamp.Merkle.tree_head(Truestamp.Merkle.new(leaves)))
      true

  """
  @doc group: "Generating proofs"
  @spec inclusion_proof(source(), integer(), integer()) ::
          {:ok, inclusion_proof()}
          | {:error, :index_out_of_range | :size_out_of_range | :invalid_subtree_hash}
  def inclusion_proof(source, index, size)
      when source?(source) and is_integer(index) and is_integer(size) do
    case Prove.inclusion(source(source), index, size) do
      {:ok, path} when is_list(path) ->
        {:ok, %{leaf_index: index, tree_size: size, inclusion_path: path}}

      {:error, reason}
      when reason in [:index_out_of_range, :size_out_of_range, :invalid_subtree_hash] ->
        {:error, reason}
    end
  end

  @doc """
  The consistency proof that the tree of `size_2` leaves extends the tree of `size_1`
  (RFC 9162, section 2.1.4.1), from any source.

  Equal sizes give an empty path. Returns `{:error, :size_out_of_range}` unless
  `0 < size_1 <= size_2` and the source can serve `size_2`, and
  `{:error, :invalid_subtree_hash}` if a function source returns anything but 32 bytes.
  Whatever a function source raises propagates. Every tree extends the empty one, so
  there is no proof from size 0: handle an old size of 0 before calling here.

  ## Examples

      iex> tree = Truestamp.Merkle.new(["a", "b", "c"])
      iex> {:ok, proof} = Truestamp.Merkle.consistency_proof(tree, 2, 3)
      iex> {proof.tree_size_1, proof.tree_size_2, length(proof.consistency_path)}
      {2, 3, 1}
      iex> Truestamp.Merkle.consistency_proof(tree, 0, 3)
      {:error, :size_out_of_range}

  """
  @doc group: "Generating proofs"
  @spec consistency_proof(source(), integer(), integer()) ::
          {:ok, consistency_proof()} | {:error, :size_out_of_range | :invalid_subtree_hash}
  def consistency_proof(source, size_1, size_2)
      when source?(source) and is_integer(size_1) and is_integer(size_2) do
    case Prove.consistency(source(source), size_1, size_2) do
      {:ok, path} when is_list(path) ->
        {:ok, %{tree_size_1: size_1, tree_size_2: size_2, consistency_path: path}}

      {:error, reason} when reason in [:size_out_of_range, :invalid_subtree_hash] ->
        {:error, reason}
    end
  end

  @doc """
  The perfect subtrees the inclusion proof of `index` in the tree of `size` leaves is made
  from, in transparency-dev/merkle's `proof.Inclusion(index, size).IDs` order.

  The path's nodes come bottom to top. A node at the right edge that is not itself a
  perfect subtree is replaced by its perfect subtrees, right to left. A tile reader
  fetches these, then computes the proof with `inclusion_proof/3`.

  Returns `{:error, :size_out_of_range}` for a size outside 0..2^64 - 1, and
  `{:error, :index_out_of_range}` unless `0 <= index < size`.

  ## Examples

      iex> Truestamp.Merkle.inclusion_subtrees(0, 7)
      {:ok, [{0, 1}, {1, 1}, {0, 6}, {1, 2}]}

  """
  @doc group: "Generating proofs"
  @spec inclusion_subtrees(integer(), integer()) ::
          {:ok, [subtree()]} | {:error, :index_out_of_range | :size_out_of_range}
  def inclusion_subtrees(index, size) when is_integer(index) and is_integer(size) do
    case Prove.inclusion_ranges(index, size) do
      {:ok, ranges} ->
        {:ok, subtrees(ranges)}

      {:error, reason} when reason in [:index_out_of_range, :size_out_of_range] ->
        {:error, reason}
    end
  end

  @doc """
  The perfect subtrees the consistency proof from `size_1` to `size_2` leaves is made
  from, in transparency-dev/merkle's `proof.Consistency(size_1, size_2).IDs` order.
  `inclusion_subtrees/2` describes the order. Equal sizes give none.

  Returns `{:error, :size_out_of_range}` unless `0 < size_1 <= size_2 <= 2^64 - 1`: there
  is no proof from size 0, so handle an old size of 0 before calling here.

  ## Examples

      iex> Truestamp.Merkle.consistency_subtrees(3, 7)
      {:ok, [{0, 2}, {0, 3}, {1, 0}, {0, 6}, {1, 2}]}

  """
  @doc group: "Generating proofs"
  @spec consistency_subtrees(integer(), integer()) ::
          {:ok, [subtree()]} | {:error, :size_out_of_range}
  def consistency_subtrees(size_1, size_2) when is_integer(size_1) and is_integer(size_2) do
    case Prove.consistency_ranges(size_1, size_2) do
      {:ok, ranges} -> {:ok, subtrees(ranges)}
      {:error, :size_out_of_range} -> {:error, :size_out_of_range}
    end
  end

  @doc """
  The perfect subtrees the root of the tree of `size` leaves is made from, right to left:
  the order they are folded in, and the reverse of transparency-dev/merkle's
  `compact.RangeNodes(0, size)`. None for size 0.

  Returns `{:error, :size_out_of_range}` for a size below 0 or above 2^64 - 1.

  ## Examples

      iex> Truestamp.Merkle.root_subtrees(7)
      {:ok, [{0, 6}, {1, 2}, {2, 0}]}

  """
  @doc group: "Generating proofs"
  @spec root_subtrees(integer()) :: {:ok, [subtree()]} | {:error, :size_out_of_range}
  def root_subtrees(size) when is_integer(size) do
    case Prove.root_ranges(size) do
      {:ok, ranges} -> {:ok, subtrees(ranges)}
      {:error, :size_out_of_range} -> {:error, :size_out_of_range}
    end
  end

  defp subtrees(ranges), do: Enum.flat_map(ranges, &Shape.subtrees/1)

  # The struct is opaque outside this module, so Prove gets its fields as a map.
  defp source(%__MODULE__{size: size, levels: levels}), do: {:tree, %{size: size, levels: levels}}
  defp source(fun), do: {:fun, fun}

  # ── Verifying proofs ──────────────────────────────────────────────────

  @doc """
  Whether `proof` shows `leaf` at its `leaf_index` in the tree `tree_head` describes:
  transparency-dev/merkle's `proof.VerifyInclusion`.

  `leaf` is the leaf's data, which is hashed with the `0x00` prefix, or
  `{:leaf_hash, hash}` for a leaf hash you computed with `leaf_hash/1`. Give only a leaf
  hash you computed yourself: one taken from a stranger skips the prefix that keeps a node
  from posing as a leaf.

  `tree_head` is `{tree_size, root}`, both from where you trust them, such as a signed
  checkpoint or `tree_head/1`. Returns `true` only when the proof's `tree_size` is that
  size and it reaches that root. Every refusal `root_from_inclusion_proof/3` makes, another
  size, another root, a root that is not 32 bytes and a size out of range give `false`:
  call `root_from_inclusion_proof/3` to learn why. It returns a boolean, never `:ok` or a
  tuple, because `if` on a tuple is always true.

  The leaf and the proof may come from a stranger, and are only ever refused. The tree
  head comes from you: one that is not a tuple of an integer and a binary raises
  `FunctionClauseError`.

  If nothing you trust states the tree's size, as when only a root is anchored, pass the
  proof's own, `{proof.tree_size, root}`: `true` then shows that the leaf is in the tree,
  but not at which index.

  Takes the options of `root_from_inclusion_proof/3`.

  ## Examples

      iex> tree = Truestamp.Merkle.new(["a", "b", "c"])
      iex> {3, root} = Truestamp.Merkle.tree_head(tree)
      iex> {:ok, proof} = Truestamp.Merkle.inclusion_proof(tree, 1)
      iex> Truestamp.Merkle.verify_inclusion("b", proof, {3, root})
      true
      iex> Truestamp.Merkle.verify_inclusion("b", proof, {4, root})
      false

  """
  @doc group: "Verifying proofs"
  @spec verify_inclusion(leaf(), inclusion_proof(), tree_head(), [option()]) :: boolean()
  def verify_inclusion(leaf, proof, tree_head, opts \\ []) when tree_head?(tree_head),
    do: Verify.inclusion?(leaf, proof, tree_head, opts) === true

  @doc """
  Whether `proof` shows that the tree `new_head` describes extends the tree `old_head`
  describes: transparency-dev/merkle's `proof.VerifyConsistency`.

  Each tree head is `{tree_size, root}`, from where you trust it, such as two signed
  checkpoints of one log. Returns `true` only when the proof's two sizes are theirs, its
  path rebuilds the old root, and it reaches the new root. Every refusal
  `root_from_consistency_proof/3` makes, other sizes, another new root, a root that is not
  32 bytes and a size out of range give `false`. A tree head that is not a tuple of an
  integer and a binary raises `FunctionClauseError`, as in `verify_inclusion/4`.

  Takes the options of `root_from_consistency_proof/3`.

  ## Examples

      iex> tree = Truestamp.Merkle.new(["a", "b", "c", "d", "e"])
      iex> {:ok, old_root} = Truestamp.Merkle.root(tree, 3)
      iex> {:ok, proof} = Truestamp.Merkle.consistency_proof(tree, 3, 5)
      iex> {5, new_root} = Truestamp.Merkle.tree_head(tree)
      iex> Truestamp.Merkle.verify_consistency({3, old_root}, proof, {5, new_root})
      true
      iex> Truestamp.Merkle.verify_consistency({3, old_root}, proof, {6, new_root})
      false

  """
  @doc group: "Verifying proofs"
  @spec verify_consistency(tree_head(), consistency_proof(), tree_head(), [option()]) ::
          boolean()
  def verify_consistency(old_head, proof, new_head, opts \\ [])
      when tree_head?(old_head) and tree_head?(new_head),
      do: Verify.consistency?(old_head, proof, new_head, opts) === true

  @doc """
  The root an inclusion proof reaches from a leaf (RFC 9162, section 2.1.3.2), at the size
  the proof states: transparency-dev/merkle's `proof.RootFromInclusionProof`.

  It checks the proof's size against nothing: compare both `proof.tree_size` and the root
  with a tree head you trust, or call `verify_inclusion/4`, which does. `leaf` is as there.

  ## Options

    * `:max_path_length` - the longest path accepted, an integer from 0 to 64 (the
      default). A path is at most ⌈log2(tree_size)⌉ nodes, so 32 fits every tree of up to
      2^32 leaves. It limits the work, not the `tree_size` a proof states.

  An unknown option, or a `:max_path_length` outside that range, raises `ArgumentError`.
  Everything else is refused with an error, never raised. The checks run in this order:

    * `:invalid_leaf` - `leaf` is neither a binary nor `{:leaf_hash, <<32 bytes>>}`.
    * `:invalid_proof` - `proof` is not a map with an integer `:leaf_index` and an
      integer `:tree_size`, each from 0 to 2^64 - 1, and a list as its `:inclusion_path`.
      Other keys are ignored.
    * `:index_out_of_range` - `leaf_index` is not below `tree_size`.
    * `:path_too_long` - the length the index and size fix is above `:max_path_length`.
    * `:wrong_path_length` - the path is not a proper list of exactly that length. It is
      counted no further than one node past it.
    * `:invalid_node` - a node is not a 32-byte binary.

  ## Examples

      iex> tree = Truestamp.Merkle.new(["a", "b", "c"])
      iex> {:ok, proof} = Truestamp.Merkle.inclusion_proof(tree, 1)
      iex> {3, root} = Truestamp.Merkle.tree_head(tree)
      iex> Truestamp.Merkle.root_from_inclusion_proof("b", proof) == {:ok, root}
      true
      iex> Truestamp.Merkle.root_from_inclusion_proof("b", %{proof | tree_size: 2})
      {:error, :wrong_path_length}

  """
  @doc group: "Verifying proofs"
  @spec root_from_inclusion_proof(leaf(), inclusion_proof(), [option()]) ::
          {:ok, hash()} | {:error, inclusion_error()}
  def root_from_inclusion_proof(leaf, proof, opts \\ []) do
    case Verify.root_from_inclusion(leaf, proof, opts) do
      {:ok, <<_::256>> = root} ->
        {:ok, root}

      {:error, reason} when reason in @inclusion_errors ->
        {:error, reason}
    end
  end

  @doc """
  The new root a consistency proof reaches from the old root (RFC 9162, section 2.1.4.2),
  at the sizes the proof states: transparency-dev/merkle's
  `proof.RootFromConsistencyProof`.

  It checks the proof's sizes against nothing: compare both sizes and the new root with
  tree heads you trust, or call `verify_consistency/4`, which does. `old_root` comes from
  the old tree head you trust: one that is not a binary raises `FunctionClauseError`.

  ## Options

    * `:max_path_length` - the longest path accepted, an integer from 0 to 65 (the
      default). The longest proof between 64-bit sizes has 65 nodes.

  An unknown option, or a `:max_path_length` outside that range, raises `ArgumentError`.
  Everything else is refused with an error, never raised. The checks run in this order:

    * `:invalid_root` - `old_root` is not 32 bytes.
    * `:invalid_proof` - `proof` is not a map with integers `:tree_size_1` and
      `:tree_size_2`, each from 0 to 2^64 - 1, and a list as its `:consistency_path`.
      Other keys are ignored.
    * `:size_out_of_range` - not `0 < tree_size_1 <= tree_size_2`.
    * `:path_too_long` - the length the sizes fix is above `:max_path_length`.
    * `:wrong_path_length` - the path is not a proper list of exactly that length. Equal
      sizes take an empty path.
    * `:invalid_node` - a node is not a 32-byte binary.
    * `:old_root_mismatch` - the path does not rebuild `old_root`.

  Equal sizes reach `old_root` itself, so they verify only against an equal new root.

  ## Examples

      iex> tree = Truestamp.Merkle.new(["a", "b", "c", "d", "e"])
      iex> {:ok, old_root} = Truestamp.Merkle.root(tree, 3)
      iex> {:ok, proof} = Truestamp.Merkle.consistency_proof(tree, 3, 5)
      iex> {5, new_root} = Truestamp.Merkle.tree_head(tree)
      iex> Truestamp.Merkle.root_from_consistency_proof(old_root, proof) == {:ok, new_root}
      true
      iex> Truestamp.Merkle.root_from_consistency_proof(Truestamp.Merkle.empty_root(), proof)
      {:error, :old_root_mismatch}

  """
  @doc group: "Verifying proofs"
  @spec root_from_consistency_proof(hash(), consistency_proof(), [option()]) ::
          {:ok, hash()} | {:error, consistency_error()}
  def root_from_consistency_proof(old_root, proof, opts \\ []) when is_binary(old_root) do
    case Verify.root_from_consistency(old_root, proof, opts) do
      {:ok, <<_::256>> = root} ->
        {:ok, root}

      {:error, reason} when reason in @consistency_errors ->
        {:error, reason}
    end
  end

  # ── Reading and storing proofs ────────────────────────────────────────

  @doc """
  Reads an untrusted inclusion proof whose hashes are spelled in `encoding` into one with
  raw hashes, checking it on the way.

  `term` is a map, a struct included, with the atom keys `:leaf_index`, `:tree_size` and
  `:inclusion_path`; other keys are ignored. A decoded JSON object has string keys and is refused as
  `:invalid_proof`, as is a format with its own field names: build this map from it
  first. `encoding` is `:hex` or `:base64`, as `decode_hash/2` reads them, or `:raw` for
  32-byte binaries.

  Returns a map with exactly those three keys, or the first check that failed. The checks
  are `root_from_inclusion_proof/3`'s from `:invalid_proof` on, in the same order: the
  path's length before any node is decoded. Takes its `:max_path_length` option.
  `encode_inclusion_proof/2` is the inverse, for `:hex` and `:base64`: a proof of raw
  hashes needs no encoding.

  ## Examples

      iex> json = %{"leaf_index" => 0, "tree_size" => 1, "inclusion_path" => []}
      iex> Truestamp.Merkle.decode_inclusion_proof(%{leaf_index: json["leaf_index"], tree_size: json["tree_size"], inclusion_path: json["inclusion_path"]}, :hex)
      {:ok, %{leaf_index: 0, tree_size: 1, inclusion_path: []}}
      iex> Truestamp.Merkle.decode_inclusion_proof(%{leaf_index: 0, tree_size: 2, inclusion_path: ["not hex"]}, :hex)
      {:error, :invalid_node}

  """
  @doc group: "Reading and storing proofs"
  @spec decode_inclusion_proof(term(), encoding(), [option()]) ::
          {:ok, inclusion_proof()} | {:error, inclusion_decode_error()}
  def decode_inclusion_proof(term, encoding, opts \\ [])
      when encoding in [:raw, :hex, :base64] do
    case Parse.inclusion(term, encoding, Parse.inclusion_cap!(opts)) do
      {:ok, %{leaf_index: index, tree_size: size, inclusion_path: path}} ->
        {:ok, %{leaf_index: index, tree_size: size, inclusion_path: path}}

      {:error, reason} when reason in @inclusion_decode_errors ->
        {:error, reason}
    end
  end

  @doc """
  Reads an untrusted consistency proof whose hashes are spelled in `encoding` into one with
  raw hashes, checking it on the way.

  `term` is a map, a struct included, with the atom keys `:tree_size_1`, `:tree_size_2`
  and `:consistency_path`; other keys are ignored, and string keys are refused as
  `:invalid_proof`. The encodings, the option and the order of the checks are
  `decode_inclusion_proof/3`'s and `root_from_consistency_proof/3`'s, from
  `:invalid_proof` to `:invalid_node`. `encode_consistency_proof/2` is the inverse.

  ## Examples

      iex> Truestamp.Merkle.decode_consistency_proof(%{tree_size_1: 3, tree_size_2: 3, consistency_path: []}, :base64)
      {:ok, %{tree_size_1: 3, tree_size_2: 3, consistency_path: []}}
      iex> Truestamp.Merkle.decode_consistency_proof(%{tree_size_1: 0, tree_size_2: 3, consistency_path: []}, :base64)
      {:error, :size_out_of_range}

  """
  @doc group: "Reading and storing proofs"
  @spec decode_consistency_proof(term(), encoding(), [option()]) ::
          {:ok, consistency_proof()} | {:error, consistency_decode_error()}
  def decode_consistency_proof(term, encoding, opts \\ [])
      when encoding in [:raw, :hex, :base64] do
    case Parse.consistency(term, encoding, Parse.consistency_cap!(opts)) do
      {:ok, %{tree_size_1: size_1, tree_size_2: size_2, consistency_path: path}} ->
        {:ok, %{tree_size_1: size_1, tree_size_2: size_2, consistency_path: path}}

      {:error, reason} when reason in @consistency_decode_errors ->
        {:error, reason}
    end
  end

  @doc """
  An inclusion proof with its path's nodes spelled in `encoding`, `:hex` or `:base64`, as
  `encode_hash/2` spells them: the inverse of `decode_inclusion_proof/3`, for a format such
  as JSON. Other keys are left out. Raises `FunctionClauseError` for a term that is not a
  map with the three keys, an integer index and size, and a list path, or for another
  encoding; and `ArgumentError` for a proof `decode_inclusion_proof/3` refuses with
  `:raw`.

  ## Examples

      iex> {:ok, proof} = Truestamp.Merkle.inclusion_proof(Truestamp.Merkle.new(["a", "b"]), 0)
      iex> text = Truestamp.Merkle.encode_inclusion_proof(proof, :hex)
      iex> text.inclusion_path == [Truestamp.Merkle.encode_hash(Truestamp.Merkle.leaf_hash("b"), :hex)]
      true
      iex> Truestamp.Merkle.decode_inclusion_proof(text, :hex) == {:ok, proof}
      true

  """
  @doc group: "Reading and storing proofs"
  @spec encode_inclusion_proof(inclusion_proof(), text_encoding()) :: inclusion_proof_text()
  def encode_inclusion_proof(
        %{leaf_index: index, tree_size: size, inclusion_path: path} = proof,
        encoding
      )
      when is_integer(index) and is_integer(size) and is_list(path) and
             encoding in [:hex, :base64] do
    %{leaf_index: index, tree_size: size, inclusion_path: path} =
      Codec.inclusion_to_text(proof, encoding)

    %{leaf_index: index, tree_size: size, inclusion_path: path}
  end

  @doc """
  A consistency proof with its path's nodes spelled in `encoding`, `:hex` or `:base64`:
  the inverse of `decode_consistency_proof/3`. Raises as `encode_inclusion_proof/2` does.

  ## Examples

      iex> tree = Truestamp.Merkle.new(["a", "b", "c"])
      iex> {:ok, proof} = Truestamp.Merkle.consistency_proof(tree, 2, 3)
      iex> text = Truestamp.Merkle.encode_consistency_proof(proof, :hex)
      iex> text.consistency_path == [Truestamp.Merkle.encode_hash(Truestamp.Merkle.leaf_hash("c"), :hex)]
      true
      iex> Truestamp.Merkle.decode_consistency_proof(text, :hex) == {:ok, proof}
      true

  """
  @doc group: "Reading and storing proofs"
  @spec encode_consistency_proof(consistency_proof(), text_encoding()) ::
          consistency_proof_text()
  def encode_consistency_proof(
        %{tree_size_1: size_1, tree_size_2: size_2, consistency_path: path} = proof,
        encoding
      )
      when is_integer(size_1) and is_integer(size_2) and is_list(path) and
             encoding in [:hex, :base64] do
    %{tree_size_1: size_1, tree_size_2: size_2, consistency_path: path} =
      Codec.consistency_to_text(proof, encoding)

    %{tree_size_1: size_1, tree_size_2: size_2, consistency_path: path}
  end

  @doc """
  An inclusion proof's binary form, for storage:

      bytes 0-7    leaf_index, unsigned 64-bit big-endian
      bytes 8-15   tree_size, unsigned 64-bit big-endian
      the rest     each path node's 32 bytes, bottom to top

  Each proof has exactly one binary form. Raises `FunctionClauseError` for a term that is
  not a map with the three keys, an integer index and size, and a list path; and
  `ArgumentError` for a proof `decode_inclusion_proof/3` refuses with `:raw`.

  ## Examples

      iex> Truestamp.Merkle.inclusion_proof_to_binary(%{leaf_index: 0, tree_size: 1, inclusion_path: []})
      <<0::64, 1::64>>

  """
  @doc group: "Reading and storing proofs"
  @spec inclusion_proof_to_binary(inclusion_proof()) :: binary()
  def inclusion_proof_to_binary(
        %{leaf_index: index, tree_size: size, inclusion_path: path} = proof
      )
      when is_integer(index) and is_integer(size) and is_list(path) do
    case Codec.inclusion_to_binary(proof) do
      binary when is_binary(binary) -> binary
    end
  end

  @doc """
  Decodes an inclusion proof's binary form. Never raises. The checks run in this order:

    * `:invalid_binary` - not a binary.
    * `:wrong_length` - shorter than the 16 bytes of the two sizes.
    * `:index_out_of_range` - `leaf_index` is not below `tree_size` (so a size of 0
      always fails here).
    * `:wrong_length` - the bytes after the sizes are not exactly the nodes they fix.

  ## Examples

      iex> Truestamp.Merkle.inclusion_proof_from_binary(<<0::64, 1::64>>)
      {:ok, %{leaf_index: 0, tree_size: 1, inclusion_path: []}}
      iex> Truestamp.Merkle.inclusion_proof_from_binary(<<1::64, 1::64>>)
      {:error, :index_out_of_range}

  """
  @doc group: "Reading and storing proofs"
  @spec inclusion_proof_from_binary(term()) ::
          {:ok, inclusion_proof()} | {:error, inclusion_binary_error()}
  def inclusion_proof_from_binary(binary) do
    case Codec.inclusion_from_binary(binary) do
      {:ok, %{leaf_index: index, tree_size: size, inclusion_path: path}} ->
        {:ok, %{leaf_index: index, tree_size: size, inclusion_path: path}}

      {:error, reason} when reason in [:invalid_binary, :wrong_length, :index_out_of_range] ->
        {:error, reason}
    end
  end

  @doc """
  A consistency proof's binary form, for storage:

      bytes 0-7    tree_size_1, unsigned 64-bit big-endian
      bytes 8-15   tree_size_2, unsigned 64-bit big-endian
      the rest     each path node's 32 bytes, bottom to top

  Each proof has exactly one binary form. Raises `FunctionClauseError` for a term that is
  not a map with the three keys, integer sizes and a list path; and `ArgumentError` for a
  proof `decode_consistency_proof/3` refuses with `:raw`.

  ## Examples

      iex> Truestamp.Merkle.consistency_proof_to_binary(%{tree_size_1: 3, tree_size_2: 3, consistency_path: []})
      <<3::64, 3::64>>

  """
  @doc group: "Reading and storing proofs"
  @spec consistency_proof_to_binary(consistency_proof()) :: binary()
  def consistency_proof_to_binary(
        %{tree_size_1: size_1, tree_size_2: size_2, consistency_path: path} = proof
      )
      when is_integer(size_1) and is_integer(size_2) and is_list(path) do
    case Codec.consistency_to_binary(proof) do
      binary when is_binary(binary) -> binary
    end
  end

  @doc """
  Decodes a consistency proof's binary form. Never raises. The checks run in this order:

    * `:invalid_binary` - not a binary.
    * `:wrong_length` - shorter than the 16 bytes of the two sizes.
    * `:size_out_of_range` - not `0 < tree_size_1 <= tree_size_2`.
    * `:wrong_length` - the bytes after the sizes are not exactly the nodes they fix.

  ## Examples

      iex> Truestamp.Merkle.consistency_proof_from_binary(<<3::64, 3::64>>)
      {:ok, %{tree_size_1: 3, tree_size_2: 3, consistency_path: []}}
      iex> Truestamp.Merkle.consistency_proof_from_binary(<<0::64, 3::64>>)
      {:error, :size_out_of_range}

  """
  @doc group: "Reading and storing proofs"
  @spec consistency_proof_from_binary(term()) ::
          {:ok, consistency_proof()} | {:error, consistency_binary_error()}
  def consistency_proof_from_binary(binary) do
    case Codec.consistency_from_binary(binary) do
      {:ok, %{tree_size_1: size_1, tree_size_2: size_2, consistency_path: path}} ->
        {:ok, %{tree_size_1: size_1, tree_size_2: size_2, consistency_path: path}}

      {:error, reason} when reason in [:invalid_binary, :wrong_length, :size_out_of_range] ->
        {:error, reason}
    end
  end
end
