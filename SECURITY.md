<!--
Copyright (c) 2025-2026 Truestamp, Inc.
SPDX-License-Identifier: Apache-2.0
-->

# Truestamp.Merkle security model

What inclusion and consistency proofs from this library prove, what they do not prove,
and the decisions behind the checks in `Truestamp.Merkle`. Written for someone reviewing the
module, writing an independent verifier against it, or deciding what a proof is worth
inside a system of their own. The module's own `@moduledoc` carries the API contract; this
file carries the reasoning.

## Reporting a vulnerability

<!-- Shared with the SECURITY.md files in truestamp/.github and truestamp-cli. Keep this
section the same in all three, apart from the repository name and the list of what to
include, and in line with https://www.truestamp.com/security#reporting. -->

Do not open a public issue, discussion, or pull request for a security report. Report it
privately instead:

1. **GitHub private vulnerability reporting** (preferred), at
   <https://github.com/truestamp/truestamp-merkle-ex/security/advisories/new>.
2. **Email** to <security@truestamp.com>, with "truestamp-merkle-ex" in the subject line.

Include a minimal reproduction where you can: the leaves, the proof and the tree head, and what
you expected to happen. Only the latest commit on `main` is supported.

We aim to acknowledge your report within three business days, and to tell you whether we
could reproduce it and what we plan to do. Please give us 90 days before publishing
details, or a shorter window if we agree on one.

Scope, safe harbor, and the rest of the terms are in
[Reporting Security Issues](https://www.truestamp.com/security#reporting) on
truestamp.com. If anything here disagrees with that page, that page applies.

## What an inclusion proof attests

An inclusion proof is a claim about one leaf and one root:

> The leaf hash of this data, SHA-256(0x00 || data), is leaf `leaf_index` of the tree of
> `tree_size` leaves whose root is that root.

It establishes existence (the leaf was in the tree when the root was computed) and
integrity (change one bit of the data, or of any node on the path, and the recomputed
root no longer matches). `verify_inclusion/4` recomputes the root and compares it with the
tree head you supplied, so the proof is only as meaningful as your confidence in that
head. `root_from_inclusion_proof/3` recomputes the same root and hands it back, or names
why the proof was refused.

The index and size are part of the claim only because the size comes from the same
trusted place as the root. A root commits to its tree's size, but no verifier can read the
size out of it, and RFC 9162's verification algorithm does not check it. Most proofs
(43,730 of the 45,150 in trees of 1 to 300 leaves) still reach their root with
`tree_size` raised by one, though no tree of that size has that
root, and the index can move with it: the last of three leaves also reaches the root as
index 1 of a two-leaf tree. Given the true size, no other index verifies, unless another
leaf has the same data, in which case that data is at that index too. This is RFC 9162's
design, not a defect: Certificate Transparency's signed tree heads and C2SP checkpoints
carry the size beside the root. So `verify_inclusion/4` takes the tree head,
`{tree_size, root}`, and refuses a proof whose `tree_size` is not the head's.
`root_from_inclusion_proof/3` checks no size; a caller of it compares the sizes itself.

## What a consistency proof attests

A consistency proof is a claim about two roots:

> The tree of `tree_size_1` leaves whose root is the old root is the first `tree_size_1`
> leaves of the tree of `tree_size_2` leaves whose root is the new root.

That is the append-only property: nothing in the old tree was changed, removed or reordered
when the new one was built. `verify_consistency/4` rebuilds both roots from the old root
and the path, and accepts only when the first rebuilt root is the old root and the second
is the new root. A proof built for another old tree fails at the first comparison
(`old_root_mismatch` from `root_from_consistency_proof/3`), and one built for another new
tree at the second.

The sizes have the same caveat as an inclusion proof's: a consistency proof into a
255-leaf tree still reaches the same root claiming 256, and one from 3 leaves to 7 still
reaches it claiming 6. `verify_consistency/4` takes both tree heads, from the checkpoints
that carry the two roots, and refuses a proof whose sizes are not theirs.

The library refuses a proof from size 0, as RFC 9162 does: the empty tree is a prefix of
every tree, so such a proof could attest nothing about the new root. transparency-dev/merkle
refuses it since its unreleased 2026 head; its latest tag, v0.0.2, accepts an empty proof
from size 0 against any two roots. C2SP tlog-witness has a witness accept an empty proof
from size 0, its starting state; that is the witness protocol's rule, to apply before
calling here. Equal sizes take
an empty path and verify only when the two roots are equal.

## What a proof does not attest

**Not that the root is the log's.** Root distribution is outside this library. A proof and
a root from the same party in the same response prove nothing about that party's honesty:
it can build a tree containing anything and hand you its root. The root has to reach the
verifier through a channel the verifier already trusts: a checkpoint signed by the log and
cosigned by witnesses, or Truestamp's hash-linked blocks committed to public blockchains.

**Not one history for everyone.** A consistency proof shows two roots you hold are one
history. It cannot show that the log gave everyone else the same roots: a log can keep two
consistent histories for two audiences. Catching that takes comparing roots across
observers, which is what C2SP witnesses do. This library has no signed checkpoints, no
witnessing and no monitoring; those belong to the log's protocol (tesserad's, for
Truestamp).

**Not creation time.** A proof carries no time. Any timing claim comes from the
surrounding system, which has to establish independently when the leaf existed and when
the root was published; the proof only ties one to the other. In Truestamp, a metadata
hash bound into the leaf fixes the submitted-after edge of a submission window, and the
commitment of the block holding that leaf to public blockchains fixes the submitted-before
edge. Even then the claim is about submission, not about when the underlying data came
into existence.

**Not authorship.** Nothing about who submitted a leaf is hashed into it unless the caller
puts it there. Truestamp records authorship deliberately outside every hash.

**Not what the leaf means.** A valid proof for leaf data `D` under root `R` says exactly
that `D` was in that tree at that position. It does not say `D` belonged to record 42, or
to account X. If an application needs that binding, it commits the identifier into the leaf
data before the leaf reaches the tree. A Truestamp item's leaf is a domain-separated
composite over the item's id along with its claims and metadata hashes, so the id is
inside the leaf the proof is about. A system that puts a bare content digest in the tree
and stores the identifier beside it in a database has no cryptographic link between the
two, and this library will not supply one.

**Not the order, and not absence.** The library builds leaves in the order given and never
sorts. Any ordering rule (Truestamp sorts a block's items by id) is the builder's, and a
root does not show it was followed. There are no absence proofs: nothing here shows that
some data is not in a tree.

## Hash construction and domain separation

Leaves and interior nodes are hashed in separate domains, as RFC 9162 section 2.1 (and RFC
6962 before it) defines:

    leaf     = SHA-256(0x00 || data)               data is any binary
    interior = SHA-256(0x01 || left || right)      left and right are 32 bytes each
    empty    = SHA-256("")                         root of a tree with no leaves

The prefix byte is what defeats the classic second-preimage attack on unprefixed Merkle
trees. Without it, 64 bytes of leaf data equal to `left || right` would hash to the same
value as the interior node above `left` and `right`, so anyone could present a node's
children as a leaf and produce a shorter valid-looking path to the root. With the prefix,
leaf data is always hashed with `0x00` and a node was hashed with `0x01`, so the two
never meet. Leaf data may be any length, 64 bytes included: the prefix alone carries this
defense, and it is enough. The tests check it on random trees: an interior node given as
leaf data verifies at no position.

**`{:leaf_hash, hash}` skips the prefix.** A caller that holds a leaf hash rather than the
data may verify with `{:leaf_hash, hash}`. That form trusts the hash to be a leaf hash: an
interior node passed as `{:leaf_hash, node}`, with the path from that node up, reaches the
root. So pass a leaf hash only when you computed it yourself from the data, or received it
from a party you trust to have. When the data comes from a stranger, pass the data.
`from_leaf_hashes/1` has the same contract on the building side.

None of this is homegrown. The tree, the audit path, the consistency proof and both
verification algorithms are RFC 9162 section 2.1's, and the library follows
transparency-dev/merkle, the Go module Tessera uses. The tests hold it to that module's
answers, to Tessera's proof builder reading tiles, to the published known answers of five
more Go implementations, and to proofs from production logs
([`vectors/interop/`][interop]).

## Hashes as text

Inside the library every hash is 32 raw bytes. Text appears only at the edge:
`encode_hash/2`, `decode_hash/2`, and the encoding argument of `encode_inclusion_proof/2`,
`decode_inclusion_proof/3` and their consistency counterparts. Each takes the encoding by
name, `:hex` or `:base64`, and never guesses it from the text: a string of 44 characters can be valid in more than one
alphabet, and a guess would let one value pass as another's spelling.

Each encoding has one spelling of a hash, and anything else is refused (`invalid_hash`, or
`invalid_node` for a path), never normalized:

- **hex**: exactly 64 lowercase characters. Uppercase is refused: two spellings of one hash
  would be two strings in stored proofs and JSON, and a caller would come to believe the
  spelling does not matter. Hexdump tools often print uppercase, so downcase before
  calling rather than reading a refusal as a cryptographic result.
- **base64**: exactly 44 characters of the standard alphabet with its padding, as C2SP
  checkpoints and tlog-proof spell hashes. The text must decode to 32 bytes and re-encode
  to itself, which refuses non-zero pad bits: Elixir's `Base.decode64("AB==")` returns
  `{:ok, <<0>>}`, so without that check four spellings decode to each hash. C2SP requires
  decoders to reject non-canonical encodings.

Base64url is not offered. None of the formats these proofs travel in (C2SP checkpoints,
tlog-proof, tesserad's JSON, Truestamp's proofs) uses it, and offering a third alphabet
would make "which encoding is this?" a question every caller has to answer.

The decoders match a fixed length before decoding, rather than a regular expression. That
closes a real hole: PCRE's `$` matches before a trailing newline, so a 64-character hash
with `\n` appended would pass such a pattern and then fail deep inside a function
documented never to fail.

## What an observer can infer from a proof

An inclusion proof states the tree's size and the leaf's position outright. Its first node
is usually a neighbouring leaf's hash, `SHA-256(0x00 || data)`, so anyone with a guess at
that neighbour's data can confirm the guess. A higher node can be a single leaf too: the
last leaf of a tree of odd size moves up unchanged and can appear in other leaves' proofs
as its own leaf hash. The other nodes are hashes over two or more leaves and confirm
nothing without all of their data. A consistency proof discloses subtree hashes of the
same kind, from the edge between the old tree and the new one.

Whether this matters is a question about the leaf data. Data that is the hash of guessable
content is exposed to that confirmation wherever it appears; data that includes something
unpredictable is not. Truestamp's leaves are composites of that kind (an item's leaf
includes its id, which has random bits, and its entropy witnesses), and Truestamp shows
each block's leaf count on its explorer anyway.

## Bounds, limits, and which entry points face untrusted input

These never raise on what a stranger can send (a leaf, a proof, a hash's text or a binary
form), only on an invalid option or an unknown encoding: `root_from_inclusion_proof/3`,
`verify_inclusion/4`, `root_from_consistency_proof/3`, `verify_consistency/4`,
`decode_inclusion_proof/3`, `decode_consistency_proof/3`, `decode_hash/2`,
`inclusion_proof_from_binary/1` and `consistency_proof_from_binary/1`. The tree heads the
verifiers take, and the old root `root_from_consistency_proof/3` starts from, come from
the caller: one of the wrong types (not a tuple of an integer and a binary, or an old root
that is not a binary) raises `FunctionClauseError`, while a root of the wrong length or a
size out of range is refused like any other value. Property tests feed them arbitrary
terms (wrong types, improper lists, bitstrings, integers past 64 bits, near-miss
spellings) and hold every answer to the documented refusals, and every well-formed one to
RFC 9162's.
`verify_*` return a boolean, so `if verify_inclusion(...)` cannot be fooled by a truthy
`{:error, _}`; the `root_from_*` functions name the refusal.

Each checks, in order, the value being proved (the leaf, or the old root), the proof's
shape and ranges, that its sizes allow a proof at all, the path length those sizes fix
against a cap, the path's actual length, and only then the nodes. The length is at most 64
for an inclusion proof and 65 for a consistency proof, since sizes are at most 2^64 - 1,
and `:max_path_length` lowers either cap (32 fits every inclusion proof in a tree of up to
2^32 leaves). The path is counted no further than one node past the length it needs, so a
path of a million elements is refused after reading one more than it needed, and no node
is decoded or hashed until the length is right. The hashing a stranger can ask for is
bounded by the cap. The binary decoders accept only the canonical form: sizes a proof can
have and exactly the bytes its path needs, so one proof never has two encodings.

The generators (`inclusion_proof/3`, `consistency_proof/3`, `root/2` and the `*_subtrees`
functions) take indexes and sizes that may come from a request. They return
`{:error, reason}` for any integer out of range and raise (`FunctionClauseError`) only for
arguments that are not integers, a source that is neither a tree nor a one-argument
function, or `inclusion_proof/2` given a function. A tree source serves sizes up to its
own. A function source is asked only for perfect subtrees inside the size requested, and a value from it that is not 32 bytes stops
the computation with `{:error, :invalid_subtree_hash}`; anything the function raises
propagates. A proof generated from fetched hashes is only as right as those hashes: when
they come from a server you do not trust, verify the proof against a root from a trusted
checkpoint, not against `root/2` over the same hashes.

`new/1`, `from_leaf_hashes/1`, `node_hash/2`, `encode_hash/2`, `encode_inclusion_proof/2`,
`encode_consistency_proof/2` and the `*_to_binary/1` encoders take your own values and
raise for ones that are not well formed: `FunctionClauseError` for the wrong types (a hash
that is not 32 bytes for `node_hash/2` and `encode_hash/2`, a term that is not a proof map
for the proof encoders), and `ArgumentError` for values: leaf hashes that are not 32 bytes
in `from_leaf_hashes/1`, and a proof the decoders would refuse.
Construction has no limit of its own on the number of leaves: a finished tree holds about
110 bytes per leaf, and building one needs more while the input and the levels are alive,
so build trees from input you control.

## Constant-time comparison

Roots are compared with `:crypto.hash_equals/2`. Everything compared is public, so this
closes no timing channel; it is a habit that costs nothing, not a defense.

## Platform requirements

Elixir 1.19 or later, on OTP 27 or later. Elixir 1.19 also runs on OTP 26, but nothing is
tested there, so OTP 26 is not supported. CI runs every gate on Elixir 1.19.0 with OTP
28.1.1, on Elixir 1.20.1 with OTP 27, 28 and 29, and on Elixir 1.20.5 with OTP 29 (the Go
interop programs on one leg only, Elixir 1.20.1 with OTP 29). The library depends only on
`:crypto` and Elixir's standard library.

[interop]: https://github.com/truestamp/truestamp-merkle-ex/tree/main/vectors/interop
