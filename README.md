<!--
Copyright (c) 2025-2026 Truestamp, Inc.
SPDX-License-Identifier: Apache-2.0
-->

# truestamp_merkle

RFC 9162 Merkle trees with inclusion and consistency proofs, in pure Elixir with no
runtime dependencies beyond OTP's `:crypto`.

The trees are RFC 9162 section 2.1's, the ones Certificate Transparency, Go's checksum
database and every C2SP tlog-tiles log build. The library follows
[transparency-dev/merkle][tdm], the Go module [Tessera][tessera] uses, and its tests hold it
to that module's answers, to Tessera's proof builder reading tiles, to five more Go
implementations, and to proofs from production logs.

**Status:** 0.2.0, released on GitHub as `v0.2.0` and not yet published to Hex. 0.2.0
changes the API (see [CHANGELOG.md](CHANGELOG.md)) but not the hashing: every root, path
and stored proof 0.1.0 produced, 0.2.0 reproduces from the same leaves in the same order.

## Use

```elixir
alias Truestamp.Merkle

tree = Merkle.new(["a", "b", "c"])
# A tree head is a size and a root, as a log's checkpoint states them.
head = Merkle.tree_head(tree)
# {3, <<...32 bytes>>}

{:ok, proof} = Merkle.inclusion_proof(tree, 2)
# %{leaf_index: 2, tree_size: 3, inclusion_path: [<<...32 bytes>>]}
true = Merkle.verify_inclusion("c", proof, head)

{:ok, old_root} = Merkle.root(tree, 2)
{:ok, consistency} = Merkle.consistency_proof(tree, 2, 3)
true = Merkle.verify_consistency({2, old_root}, consistency, head)

# Raw bytes inside; hex or base64 at the edge, and the caller always names which.
text = Merkle.encode_inclusion_proof(proof, :base64)
# %{leaf_index: 2, tree_size: 3, inclusion_path: ["...44 characters..."]}
json = text |> JSON.encode!() |> JSON.decode!()

{:ok, ^proof} =
  Merkle.decode_inclusion_proof(
    %{
      leaf_index: json["leaf_index"],
      tree_size: json["tree_size"],
      inclusion_path: json["inclusion_path"]
    },
    :base64
  )

binary = Merkle.inclusion_proof_to_binary(proof)
{:ok, ^proof} = Merkle.inclusion_proof_from_binary(binary)
```

Proofs and roots can also come from a function that returns perfect-subtree hashes, such
as one that reads a tlog-tiles log's tiles:

```elixir
{:ok, subtrees} = Merkle.inclusion_subtrees(index, size)
hashes = fetch_from_tiles(subtrees)   # a map from {level, index} to its 32-byte hash
{:ok, proof} = Merkle.inclusion_proof(&Map.fetch!(hashes, &1), index, size)
# Then verify it against a tree head you trust, never one built from the same tiles.
```

[`examples/usage.exs`][example] runs the API from end to end (`task example`).

Until it is on Hex, depend on the GitHub tag:

```elixir
{:truestamp_merkle, github: "truestamp/truestamp-merkle-ex", tag: "v0.2.0", depth: 1}
```

Mix takes one spec per dependency in a build, and compares `tag` and `depth` as well as
the URL. So every project in one build names it with exactly these options.

The module documentation covers every function, and [SECURITY.md](SECURITY.md) what each
proof does and does not attest.

## The tree contract

### Leaves

- **Leaf data** is any binary, of any length, the empty one included. The leaf hash is
  `SHA-256(0x00 || data)`. A caller that holds only leaf hashes builds with
  `from_leaf_hashes/1` and verifies with `{:leaf_hash, hash}` in place of the data.
- **Order** is the order given: leaf `i` is the `i`th element. The library never sorts. A
  caller that wants a canonical order (Truestamp's blocks sort by entry id) sorts first.
- **Hashes** are 32 raw bytes everywhere inside the library: leaf hashes, nodes, roots and
  path nodes.

### Building a tree

The root of leaves `D[0]` to `D[n-1]` is RFC 9162's `MTH(D[n])`:

- `MTH({})` is `SHA-256("")`, which is
  `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.
- `MTH({d})` is `SHA-256(0x00 || d)`, the leaf hash.
- For `n > 1`, with `k` the largest power of two smaller than `n`,
  `MTH(D[n])` is `SHA-256(0x01 || MTH(D[0:k]) || MTH(D[k:n]))`.

Level by level, the same tree is: hash each adjacent pair of a level, left to right, into
`SHA-256(0x01 || left || right)`, and carry an unpaired last hash up unchanged. Nothing is
padded. The `0x00` and `0x01` prefixes keep leaves and nodes apart, so an interior node
can never be presented as leaf data.

### Inclusion proofs

```elixir
%{leaf_index: index, tree_size: size, inclusion_path: [hash, ...]}
```

The path is RFC 9162's `PATH(index, D[size])`, bottom to top, verified by section
2.1.3.2's algorithm. It carries no left or right markers: the index and size give each
node's side and fix the path's length, at most 64 nodes.

### Consistency proofs

```elixir
%{tree_size_1: old_size, tree_size_2: new_size, consistency_path: [hash, ...]}
```

The path is RFC 9162's `PROOF(old_size, D[new_size])`, verified by section 2.1.4.2's
algorithm: from the old root it rebuilds both roots, and it succeeds only when the first
equals the old root and the second the new one. It needs `0 < old_size <= new_size`.
Equal sizes take an empty path and verify only when the roots are equal. When the old size
is a power of two, the old tree is a perfect subtree of the new one, so the path omits it
and the verifier supplies the old root. A path is at most 65 nodes, reached from
2^63 - 1 to 2^64 - 1.

A proof from size 0 is refused, as RFC 9162 refuses it, and transparency-dev/merkle since
its unreleased 2026 head (the version tesserad pins). Its latest tag, v0.0.2, which
Tessera v1.0.4 requires, still accepts an empty proof from size 0 against any two roots.
Every tree extends the empty one, so handle an old size of 0 before calling here. C2SP
tlog-witness's rule, that a witness accepts an empty proof from size 0, is such a rule; a
witness also caps a proof at 63 lines (`max_path_length: 63`).

**Verification takes tree heads.** A root commits to its tree's size, but no verifier
can read the size out of it: most inclusion proofs still reach their root with
`tree_size` raised by one, and a consistency proof into a 255-leaf tree still reaches the
same root claiming 256. So `verify_inclusion/4` and `verify_consistency/4` take the
trusted `{tree_size, root}` heads, as a checkpoint states them, and accept a proof only
when its sizes are the heads' sizes and it reaches their roots.
`root_from_inclusion_proof/3` and `root_from_consistency_proof/3` return the root a proof
reaches, or why it was refused, and check no size: compare both yourself.

### Refusals

Verification never raises on what a stranger sends, and never repairs a proof. The checks
run in this order, and `root_from_inclusion_proof/3` returns the first that fails. For an
inclusion proof:

1. `invalid_leaf`: the leaf is neither a binary (leaf data) nor `{:leaf_hash, hash}` with a
   32-byte hash.
2. `invalid_proof`: the proof is not a map with integers `leaf_index` and `tree_size` in
   0..2^64 - 1 and a list as `inclusion_path`. Other keys are ignored.
3. `index_out_of_range`: `leaf_index` is not below `tree_size`.
4. `path_too_long`: the length the index and size fix is over the cap (64 by default, or
   `:max_path_length`). The path is not read.
5. `wrong_path_length`: the path is not a proper list of exactly that length. It is counted
   no further than one node past it.
6. `invalid_node`: a node is not 32 bytes (or, when decoding text, not a canonical spelling
   of 32 bytes).

For a consistency proof: `invalid_root` (the old root is not 32 bytes), `invalid_proof`,
`size_out_of_range` (`tree_size_1` is 0 or above `tree_size_2`), `path_too_long` (cap 65),
`wrong_path_length`, `invalid_node`, and last `old_root_mismatch` (the path rebuilds another
old root).

The verdicts are RFC 9162's, and every implementation must refuse these proofs. The order
of the checks is this library's: a port that names refusals as it does checks in this
order, and another implementation may check in another, so a proof that fails two checks
may get another name there. `verify_inclusion/4` and `verify_consistency/4` are `false`
for all of these, and for a tree head whose root is not 32 bytes, whose size is out of
range, or whose size is not the proof's.

A tree head, and the old root `root_from_consistency_proof/3` starts from, come from you
rather than a stranger, so their types are checked like any other argument's: a head that
is not a tuple of an integer and a binary raises `FunctionClauseError`, and the compiler
often reports it first.

### Storing a proof

Each proof has one binary form, 16 bytes plus 32 for each node its sizes require:

    inclusion     leaf_index (8 bytes, big-endian), tree_size (8), the nodes, bottom to top
    consistency   tree_size_1 (8 bytes, big-endian), tree_size_2 (8), the nodes, bottom to top

Decoding refuses anything else, so a proof has exactly one encoding: `invalid_binary` for
an argument that is not a binary, `index_out_of_range` or `size_out_of_range` for sizes a
proof cannot have, and `wrong_length` for any other length. The inclusion form is 0.1.0's
byte for byte.

### Text

A hash's text forms are lowercase hex (64 characters) and padded standard base64 (44
characters, as C2SP checkpoints and tlog-proof spell roots). Decoding is strict: uppercase
hex, whitespace, missing padding, non-zero pad bits and the URL-safe alphabet are refused
(`invalid_hash`), so one hash has one spelling. The caller always names the encoding; the
library never guesses. Base64url is left out on purpose: none of the formats these proofs
travel in uses it.

## Known answers

`vectors/merkle.json` is the source of truth for this library's known answers, and a port
must reproduce every value in it. `vectors/generate.exs` writes it from
`test/support/rfc9162.ex`, a transcription of RFC 9162 section 2.1 that shares no code
with the library (the recursive MTH, PATH, PROOF and SUBPROOF, and both verification
loops). The script runs with plain `elixir` and loads only that file, so it cannot load
the library, and it checks every root it writes against what the RFC's verification
reaches and every refusal against the RFC's loops. CI fails if the
file and the generator disagree, and the tests hold the library to every value. Hashes and
binary forms are lowercase hex. The file's sections:

- `constants`: `empty_root`, `max_inclusion_path` (64), `max_consistency_path` (65) and
  `max_tree_size` (2^64 - 1).
- `trees`: each tree's `leaf_data_hex`, `tree_size`, `root`, and `prefix_roots`, the root
  of every prefix from 0 leaves to all of them. Its `inclusion` and `consistency` cases give
  the proof's fields, the `subtrees` it is built from (as `[level, index]`, in
  transparency-dev/merkle's order) and its `binary_hex`.
- `inclusion_accepts` and `consistency_accepts`: proofs a verifier must accept at sizes up
  to 2^64 - 1, with the root each reaches, the `max_path_length` it needs and its
  `binary_hex`. They come from a tree whose leaf `i` is the data `periodic <i mod 8>`, whose
  subtree hashes are cheap at any size.
- `inclusion_refusals` and `consistency_refusals`: inputs a verifier must refuse: the
  `leaf` (`{"data_hex": ...}` for leaf data, `{"leaf_hash": ...}` for a leaf hash) or the
  `old_root`, the `proof`, the `max_path_length`, and the `error` this library names. A
  value in a refusal may be of any JSON type; a string of lowercase hex stands for the
  bytes it spells, whatever their length. A refusal with `"order": true` fails more than
  one check, and its `error` is the one this library's order reaches first.
- `binary_refusals`: binary forms (`kind` is `inclusion` or `consistency`) the decoders
  must refuse, with the `error`.
- `hash_text`: hash spellings a decoder must accept (`encoding`, `text` and the `hash`)
  and refuse (`encoding` and `text_hex`, the refused text's bytes in hex).

Two things a port gets wrong easily. Some integers in the file are above 2^53, past which a
double cannot hold every integer, so read it with a JSON parser that keeps 64-bit integers
exact. And check every character of a hex or base64 value before decoding it: common
decoders skip whitespace or ignore pad bits, and the refusals include values that only
such a check rejects.

The values below are a summary of that file.

**Small trees.** Tree `leaf-n`'s leaf data are the 32 bytes of `SHA-256("leaf1")` to
`SHA-256("leaf<n>")`, in that order.

| n | Root |
|---|---|
| 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| 1 | `e6f3e0324c47532b4584166b9cdcbfb5f1dceaac9b097512d0e9e8501977daa0` |
| 2 | `5d3d9c89b11a0055ba0e43c2aaf4d3814717c01a8079bc1d05db80c41852b0f5` |
| 3 | `f078fbabd10cf51db1dc3552d960996e0fdae24ca5559d3aec20bf04cb65c441` |
| 4 | `1d8219ac8846f635dab3201c241583de32a73ca2f1b361cec04a419ae7806324` |
| 5 | `3d7804d812524d931d28e05e6ee06d73a1f4c8c3a4f47a4210b14af54794b6fa` |
| 6 | `eeb8408c501ba0bd6ad670d40a2252226bff000f8551ba513bee7e5ff6675bd9` |
| 7 | `df96a3ff1e450beeb5dc7e83e77f9a9f93508f4316d20c842a529c07fd82590f` |
| 8 | `1c24772836336888fb591f49966a0e0c11a9d9a894e4ae6c478615f08f0ac30e` |

**Inclusion.** In the two-leaf tree, leaf 0's path is the single node
`d78acbc356fa171ce40bb72ffa74cbde06c36aefc2678a9af18d3975581e969f`, and its binary form is
48 bytes:
`00000000000000000000000000000002d78acbc356fa171ce40bb72ffa74cbde06c36aefc2678a9af18d3975581e969f`.
In the three-leaf tree, leaf 2 is the unpaired leaf, so its path is the single node over
the first two leaves, which is the two-leaf tree's root.

**Consistency.** From 3 leaves to 7, the proof has four nodes:

    1b7d5497f79500701b2e5c8ff00010666252817d012db3d84e2a641492a68eb8
    c2e7979d2ea265225fca0b663d4966941719aa14486cd50bb867062f94f39415
    5d3d9c89b11a0055ba0e43c2aaf4d3814717c01a8079bc1d05db80c41852b0f5
    30cc0a0543899519384d0d7be479e1cc27d266e2d8308f5d6db1fff4f7ea6914

built from the subtrees `[0, 2]`, `[0, 3]`, `[1, 0]`, `[0, 6]` and `[1, 2]` (the last two
are hashed together into the fourth node). From 4 leaves to 8, the old tree is the new
one's left half, so the proof is its right half alone:
`d8d0ec63817e9eddfb4a7823978d04bdb677a338ef56ed0839f09edac915ca38`.

**A larger tree.** 300 leaves, the 32 bytes of `SHA-256("bigleaf1")` to
`SHA-256("bigleaf300")`, have the root
`41c2631074f52162508f886a3e49a03d930639906fad474f18fe77afe18111b1`. Leaf 0's path has
nine nodes, and leaf 299's five.

**The longest proofs.** Leaf 0 of 2^64 - 1 leaves has a 64-node path, and the proof from
2^63 - 1 leaves to 2^64 - 1 has 65 nodes. Both verify.

## Checked against other implementations

`vectors/interop/` holds known answers from transparency-dev/merkle (at the version
Tessera uses), Tessera's own proof builder reading tiles, golang.org/x/mod's sumdb/tlog,
sigsum-go, CometBFT, certificate-transparency-go and codenotary/merkletree, and from other
published data: inclusion proofs from Rekor's production log, the tessera and
serverless-log test log, and ics23's test vectors. Each file holds the values each
project's tests publish, the corrupted proofs they reject, and cases computed with the
implementation's own functions (named `generated:`). The tests hold this library to every
root, verdict and subtree list in them, and to the RFC 9162 verdict where an
implementation departs from it. [`vectors/interop/README.md`][interop] lists every
source, counts the cases, and names each departure.

`mix test --include go_interop` also runs each Go implementation over its file and over
this library's own `vectors/merkle.json`: every root, every proof generated and verified,
the 64- and 65-node proofs at 2^64 - 1, and the refusals any RFC 9162 verifier must make.

## Performance

Measured with [`bench/performance.exs`][bench] (`task bench`, in the `prod` environment;
`task bench -- --markdown` prints this table) on an Apple M3 Max with 64 GB, running
Elixir 1.20.1 on OTP 29. A tree is built by one process; the build time is the median of
three builds, and the proof and verify times are means over up to 10,000 random leaves.

| Leaves | Depth | Build | Build rate | Tree memory | Prove | Verify | Prove ext. | Verify ext. | Proof size |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1,000 | 10 | 0.4 ms | 2,242,152/s | 109.8 KB | 0.4 us | 2.7 us | 0.4 us | 3.8 us | 336 B |
| 10,000 | 14 | 4.8 ms | 2,090,738/s | 1.1 MB | 0.6 us | 3.7 us | 0.6 us | 4.7 us | 464 B |
| 100,000 | 17 | 59.9 ms | 1,669,338/s | 10.7 MB | 0.7 us | 4.1 us | 0.7 us | 5.8 us | 560 B |

- **Build rate** is about two million leaves a second up to 10,000 leaves, and 1.6 million
  at 100,000. The leaves here are 32-byte digests; longer leaf data costs its hashing.
- **Prove** is an inclusion proof's generation and **Prove ext.** a consistency proof's,
  from a random older size. Proofs hold at most one node per level, so their time and size
  grow with the base-2 logarithm of the leaf count. Proof size is the binary form of the
  longest inclusion proof, leaf 0's: 16 bytes for the index and size, and 32 bytes per
  node. Each timing follows one untimed pass, so it leaves out the first copy of the tree
  into the measuring process.
- **Verify** and **Verify ext.** check those proofs against tree heads. Each checks the
  shape of every value it is given before it hashes once per node.
- **Tree memory** is the finished tree's size on the heap: about 110 bytes per leaf (the
  script's KB and MB are 1,024 and 1,048,576 bytes). Building needs more while the input,
  the levels and the finished tree are all alive, so size a large workload by memory
  before time.
- Timings vary between runs by a few percent, and by more on a busy machine.

## Development

`.tool-versions` pins the tools: Erlang, Elixir, Go (for the interop programs) and the
[Task](https://taskfile.dev) runner. With [mise](https://mise.jdx.dev) installed,
`mise install` puts them in place, and then:

    task setup       fetch the Hex packages and the Go interop programs' modules
    task test        run the test suite, or the files given after --; it needs no Go
    task test-go     run the suite and the Go interop programs
    task cover       run the suite and fail below 100% line coverage (report in cover/)
    task fuzz        run the property tests again and again on fresh seeds (RUNS=20)
    task precommit   format, then every gate CI runs: strict compile, credo, dialyzer,
                     vectors, unused deps, the docs, the example, and the tests at 100%
                     coverage with the Go interop programs
    task docs-check  build the HexDocs pages, failing on any warning
    task example     run examples/usage.exs, the API from end to end
    task bench       measure the performance table

`task` lists the rest. CI runs `task ci`, the precommit gates with formatting checked
instead of rewritten, on Elixir 1.20.1 with OTP 27, 28 and 29, on Elixir 1.20.5 with
OTP 29, and on Elixir 1.19.0, the oldest Elixir `mix.exs` allows, with OTP 28.1.1. The Go
interop programs check other implementations rather than this Elixir, so one leg (Elixir
1.20.1 on OTP 29) runs them. The library needs Elixir 1.19 or later on OTP 27 or later.

## License

Apache License 2.0. See [LICENSE](LICENSE).

Copyright (c) 2025-2026 Truestamp, Inc.

[tdm]: https://github.com/transparency-dev/merkle
[tessera]: https://github.com/transparency-dev/tessera
[interop]: https://github.com/truestamp/truestamp-merkle-ex/blob/main/vectors/interop/README.md
[bench]: https://github.com/truestamp/truestamp-merkle-ex/blob/main/bench/performance.exs
[example]: https://github.com/truestamp/truestamp-merkle-ex/blob/main/examples/usage.exs
