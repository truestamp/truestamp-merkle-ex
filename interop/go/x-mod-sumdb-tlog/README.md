<!--
Copyright (c) 2025-2026 Truestamp, Inc.
SPDX-License-Identifier: Apache-2.0
-->

# x-mod-sumdb-tlog

A Go program that checks truestamp_merkle against `golang.org/x/mod/sumdb/tlog`
v0.41.0, the transparency log behind the Go checksum database. tlog follows
RFC 9162 section 2.1 exactly, the same contract as the library, for both
inclusion proofs (`ProveRecord`, `CheckRecord`) and consistency proofs
(`ProveTree`, `CheckTree`).

The program lives at `interop/go/x-mod-sumdb-tlog/` in the truestamp_merkle
repository, and its fixture at `vectors/interop/x-mod-sumdb-tlog.json`.

It does two things:

1. **Fixture.** It regenerates `vectors/interop/x-mod-sumdb-tlog.json` from the
   upstream test literals with tlog's own functions, requires the file to be
   byte-identical, and checks every entry with tlog. The file's `inclusion` and
   `consistency` sections hold what upstream publishes or asserts: the sumdb
   client tests' trees and the proof of misbehavior that `TestClientFork`
   records, and `TestTree`'s proofs with each of its corruptions. They also
   hold edge cases built over the same data, which upstream never asks
   about. The client_test.go cases take their `upstream_expectation` from a
   replay of the sumdb client's lookups through `tlog.TileHashReader`,
   because upstream asserts those statements through the client and never
   through `tlog.CheckRecord` or `tlog.CheckTree`. The program also compares
   tlog with the independent RFC 9162 reference in `interop/go/ours` (through
   `reference.go`) on every case, and on every proof of upstream's whole
   `TestTree` range (sizes 1 to 100).
2. **Ours** (`-ours`). It checks the library's `vectors/merkle.json` with tlog
   through the shared checker in `interop/go/ours`. Every root of every prefix
   of every tree, every inclusion and consistency proof is generated with tlog
   and verified with tlog, and so is every accepted proof tlog can take. The
   refusals any RFC 9162 verifier must make are refused against every
   candidate root. tlog accepts none of them.

## Running

From this directory:

```sh
go run . -fixtures ../../../vectors/interop/x-mod-sumdb-tlog.json -ours ../../../vectors/merkle.json
go run . -fixtures ../../../vectors/interop/x-mod-sumdb-tlog.json -write   # regenerate, then check
```

The library's `go_interop` test tag (`mix test --include go_interop`) runs the
first command with absolute paths and requires exit status 0.

`-fixtures` is required; `-ours` and `-write` are optional. On success the
program prints `OK fixtures golang.org/x/mod@v0.41.0: <counts>`, plus
`OK ours golang.org/x/mod@v0.41.0: <counts>` with `-ours`, and exits 0. Each
problem is one line starting `FAIL fixtures ` or `FAIL ours `, and the exit
status is 1. A bad command line (an unknown flag, a flag with a missing or
empty value, a repeated flag, a positional argument, or no `-fixtures`) prints
one line `FAIL usage: <reason>` and exits 1. `-h` prints the usage to stderr
and exits 0. The program reads only the two paths it is given. After the
module cache is warm it needs no network
(`GOFLAGS=-mod=mod GOPROXY=off GOTOOLCHAIN=local go run . ...` works).

## What -ours pins

The shared checker fails unless the cases it skips, the refusals tlog accepts,
and the number of cases past `MaxSize`, are exactly those `ours.go` pins. tlog
accepts no refusal. It skips the 12 refusals whose leaf hash, node or old root
is not 32 bytes: such a value cannot be handed to tlog at all, since
`tlog.Hash` is `[32]byte`. The other refusals must carry tlog's texts:
`tlog: invalid inputs in CheckRecord`, `tlog: invalid inputs in CheckTree` and
`invalid transparency proof`.

Not asked: the 10 refusals whose leaf, node or old root is a JSON number or
null, which tlog's `Hash` and proof types cannot hold, and the 15 cases with a
tree size past 2^62 (below). The OK line counts both, and `ours.go` pins the 15.

tlog has no node IDs, so the checker gets no subtree lists. The program reads
the stored-hash indexes each proof asks its `HashReader` for. It confirms they
are the file's subtrees for every tree proof: the same perfect subtrees, in
increasing stored-hash order rather than the file's order where the two
differ. The empty tree's root is checked: `TreeHash(0)` is SHA-256 of nothing.

## Limits of tlog

tlog uses `int64` sizes, and it never returns for a tree of more than 2^62
leaves: its `maxpow2` helper loops forever there, because `1<<63` is negative
and `1<<64` is 0. `-ours` sets the shared checker's `MaxSize` to 2^62, so a case
past it is not asked (today every such case is past `int64` too). The adapter
still refuses, instead of making, any call that would not return, and the
fixture check guards every size it reads from the file the same way.

## Files

- `main.go`: fixture generation and entry-by-entry checks.
- `consistency.go`: the fixture's `consistency` section.
- `upstream.go`: the upstream literals, each with its file and line.
- `clientpath.go`: the sumdb client lookup replay.
- `edges.go`, `reference.go`: inclusion edge cases, and the comparisons with the
  RFC 9162 reference in `interop/go/ours`.
- `sources.go`: the fixture's sources and notes.
- `ours.go`: the `-ours` adapter over `interop/go/ours`.
- `LICENSE-golang-x-mod`, `NOTICE`: upstream license and attribution.
