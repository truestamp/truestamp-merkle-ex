// Copyright (c) 2025-2026 Truestamp, Inc.
// SPDX-License-Identifier: Apache-2.0
//
// Contains logic transcribed from github.com/transparency-dev/tessera at
// v1.0.3-0.20261216093414-6233b32447b0 (Apache-2.0, Copyright Google LLC):
// storage/internal/integrate.go:118-219 (treeBuilder.newRange and integrate),
// :324-365 (tileWriteCache.Visitor and Tiles) and :395-407 (populatedTile.Set),
// and storage/posix/files.go:418-443 and :485-518 (doIntegrate, storeTile,
// writeTile). Package storage/internal cannot be imported from outside the
// module. The upstream license is vendored as LICENSE-tessera; see NOTICE.

package main

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/transparency-dev/merkle/compact"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/tessera/api"
	"github.com/transparency-dev/tessera/api/layout"
	"github.com/transparency-dev/tessera/client"
	"github.com/truestamp/truestamp-merkle-ex/interop/go/ours"
)

var hasher = rfc6962.DefaultHasher

// tileLog is a log as Tessera's storage leaves it after integrating its leaves:
// the checkpoint root and the hash tiles, each stored at its tlog-tiles path.
type tileLog struct {
	size  uint64
	root  []byte
	tiles map[string][]byte // by layout.TilePath(level, index, layout.PartialTileSize(level, index, size))
}

type tileID struct{ level, index uint64 }

// integrate builds the log of leafHashes the way Tessera's storage does when it
// integrates them into an empty log: storage.Integrate with fromSize 0
// (storage/internal/integrate.go:84-87, :146-219), then storeTile for every tile
// it returns (storage/posix/files.go:428-437, :485-518). The root is the one
// Tessera puts in the new checkpoint.
func integrate(leafHashes [][]byte) (*tileLog, error) {
	rf := &compact.RangeFactory{Hash: hasher.HashChildren}
	// newRange(ctx, 0) (integrate.go:118-144): compact.RangeNodes(0, 0) is empty,
	// so no tile is read.
	baseRange, err := rf.NewRange(0, 0, nil)
	if err != nil {
		return nil, fmt.Errorf("NewRange(0, 0): %v", err)
	}
	if _, err := baseRange.GetRootHash(nil); err != nil { // integrate.go:157-160
		return nil, fmt.Errorf("invalid log state, unable to recalculate root: %v", err)
	}
	size := uint64(len(leafHashes))
	if size == 0 {
		// integrate.go:161-169: compact.Range has no root for the empty tree, so
		// Tessera uses RFC 6962's.
		return &tileLog{size: 0, root: hasher.EmptyRoot(), tiles: map[string][]byte{}}, nil
	}

	// tileWriteCache.Visitor (integrate.go:324-356) with populatedTile.Set
	// (:395-407): each node's tile-space address; the nodes on a tile's bottom
	// row are its hashes. A new log has no tile to read first (:335-349).
	// Tiles() (:359-365) keeps only those bottom rows.
	tiles := map[tileID][][]byte{}
	var visitErr error
	visitor := func(id compact.NodeID, hash []byte) {
		tileLevel, tileIndex, nodeLevel, nodeIndex := layout.NodeCoordsToTileAddress(uint64(id.Level), id.Index)
		if nodeLevel != 0 {
			return
		}
		if nodeIndex > 255 { // populatedTile.Set panics here (:397-399)
			visitErr = fmt.Errorf("weird node ID %v", id)
			return
		}
		k := tileID{tileLevel, tileIndex}
		t := tiles[k]
		if l := uint64(len(t)); nodeIndex >= l {
			t = append(t, make([][]byte, nodeIndex-l+1)...)
		}
		t[nodeIndex] = hash
		tiles[k] = t
	}
	newRange := rf.NewEmptyRange(0) // integrate.go:175-184
	for _, e := range leafHashes {
		if err := newRange.Append(e, visitor); err != nil {
			return nil, fmt.Errorf("newRange.Append(): %v", err)
		}
	}
	if err := baseRange.AppendRange(newRange, visitor); err != nil { // :192-194
		return nil, fmt.Errorf("failed to merge new range onto existing log: %v", err)
	}
	if visitErr != nil {
		return nil, visitErr
	}
	// No visitor here: it would be handed the ephemeral nodes (:201-206).
	root, err := baseRange.GetRootHash(nil)
	if err != nil {
		return nil, fmt.Errorf("failed to calculate new root hash: %v", err)
	}

	l := &tileLog{size: baseRange.End(), root: root, tiles: map[string][]byte{}}
	for id, nodes := range tiles {
		// storeTile (files.go:485-503) and writeTile (:505-518).
		if n := len(nodes); n == 0 || n > layout.TileWidth {
			return nil, fmt.Errorf("tile %v: tileSize %d must be > 0 and <= %d", id, n, layout.TileWidth)
		}
		for i, h := range nodes {
			if len(h) != hasher.Size() {
				return nil, fmt.Errorf("tile %v: node %d missing", id, i)
			}
		}
		raw, err := api.HashTile{Nodes: nodes}.MarshalText()
		if err != nil {
			return nil, fmt.Errorf("failed to marshal tile: %v", err)
		}
		l.tiles[layout.TilePath(id.level, id.index, layout.PartialTileSize(id.level, id.index, l.size))] = raw
	}
	return l, nil
}

// tileRequest is one call of a client.TileFetcherFunc.
type tileRequest struct {
	level, index uint64
	p            uint8
}

func (r tileRequest) path() string { return layout.TilePath(r.level, r.index, r.p) }

// tileServer serves tiles as a client.TileFetcherFunc, keeping the contract
// client/client.go:73-81 sets: a partial tile that does not exist is answered
// with the full tile if that exists, and a tile with neither is
// os.ErrNotExist. It records what it is asked for.
type tileServer struct {
	tiles map[string][]byte

	mu        sync.Mutex
	requests  []tileRequest
	fallbacks int
}

func newTileServer(tiles map[string][]byte) *tileServer {
	return &tileServer{tiles: tiles}
}

func (s *tileServer) fetch(_ context.Context, level, index uint64, p uint8) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = append(s.requests, tileRequest{level, index, p})
	if t, ok := s.tiles[layout.TilePath(level, index, p)]; ok {
		return t, nil
	}
	if p != 0 {
		if t, ok := s.tiles[layout.TilePath(level, index, 0)]; ok {
			s.fallbacks++
			return t, nil
		}
	}
	return nil, fmt.Errorf("tile %s: %w", layout.TilePath(level, index, p), os.ErrNotExist)
}

// requested is the sorted set of tile paths asked for, and the number of
// requests (a tile is fetched at most once per ProofBuilder:
// client/client.go:473-497).
func (s *tileServer) requested() ([]string, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	set := map[string]bool{}
	for _, r := range s.requests {
		set[r.path()] = true
	}
	return slices.Sorted(maps.Keys(set)), len(s.requests)
}

// proofBuilder is a fresh client.ProofBuilder for a tree of size over tiles,
// with the server that records what it fetches.
func proofBuilder(size uint64, tiles map[string][]byte) (*client.ProofBuilder, *tileServer, error) {
	srv := newTileServer(tiles)
	pb, err := client.NewProofBuilder(context.Background(), size, srv.fetch)
	return pb, srv, err
}

// tilesOf is the sorted set of tile paths holding the given nodes in a tree of
// size, as Tessera's node cache addresses them (client/client.go:475-487).
func tilesOf(ids []compact.NodeID, size uint64) []string {
	set := map[string]bool{}
	for _, id := range ids {
		level, index, _, _ := layout.NodeCoordsToTileAddress(uint64(id.Level), id.Index)
		set[layout.TilePath(level, index, layout.PartialTileSize(level, index, size))] = true
	}
	return slices.Sorted(maps.Keys(set))
}

// describeTiles summarizes a log's tiles by level: "level 0: 273 full +
// 273.p/112; level 1: ...".
func describeTiles(l *tileLog) string {
	type row struct {
		full     int
		partials []string
	}
	rows := map[string]*row{}
	for path := range l.tiles {
		parts := strings.SplitN(strings.TrimPrefix(path, "tile/"), "/", 2)
		r := rows[parts[0]]
		if r == nil {
			r = &row{}
			rows[parts[0]] = r
		}
		if strings.Contains(parts[1], ".p/") {
			r.partials = append(r.partials, parts[1])
		} else {
			r.full++
		}
	}
	levels := slices.Sorted(maps.Keys(rows))
	sort.Slice(levels, func(i, j int) bool {
		return len(levels[i]) < len(levels[j]) || len(levels[i]) == len(levels[j]) && levels[i] < levels[j]
	})
	out := make([]string, 0, len(levels))
	for _, lv := range levels {
		r := rows[lv]
		var s []string
		if r.full > 0 {
			s = append(s, fmt.Sprintf("%d full", r.full))
		}
		sort.Strings(r.partials)
		s = append(s, r.partials...)
		out = append(out, fmt.Sprintf("level %s %s", lv, strings.Join(s, " + ")))
	}
	return strings.Join(out, "; ")
}

// grownServer is the tile set a client with a checkpoint of size n sees once
// the log has grown to big (whose leaves begin with the n leaves): every full
// tile of the grown log, and the size-n partial tiles only where the grown log
// has not filled that tile. Tessera's POSIX storage removes a tile's partial
// versions once it is full (storage/posix/files.go:861-920, garbageCollect),
// so ProofBuilder must then take the full tile and truncate it
// (client/client.go:534-551).
func grownServer(n *tileLog, big *tileLog) *tileServer {
	tiles := map[string][]byte{}
	for path, t := range big.tiles {
		if !strings.Contains(path, ".p/") {
			tiles[path] = t
		}
	}
	for path, t := range n.tiles {
		if i := strings.Index(path, ".p/"); i >= 0 {
			if _, full := tiles[path[:i]]; full {
				continue
			}
		}
		tiles[path] = t
	}
	return newTileServer(tiles)
}

// c2spTiles is the tile set of a tree of size from the tlog-tiles definition
// alone (https://c2sp.org/tlog-tiles): the tile at level L and index N holds
// the hashes of the perfect subtrees of height 8L numbered 256N to 256N+255,
// as many of them as the tree has; one with fewer than 256 is partial, served
// at a ".p/<width>" path. The hashes come from the RFC 9162 reference, and the
// paths from the spec's own encoding, not from Tessera's helpers.
func c2spTiles(ref *ours.RFCTree, size uint64) map[string][]byte {
	out := map[string][]byte{}
	for level := uint64(0); level*8 < uint64(ref.Levels()); level++ {
		width := size >> (8 * level)
		if width == 0 {
			break
		}
		row := ref.Level(int(8 * level))
		for n := uint64(0); n*256 < width; n++ {
			lo, hi := n*256, min(n*256+256, width)
			path := fmt.Sprintf("tile/%d/%s", level, c2spIndex(n))
			if hi-lo < 256 {
				path += fmt.Sprintf(".p/%d", hi-lo)
			}
			out[path] = bytes.Join(row[lo:hi], nil)
		}
	}
	return out
}

// c2spIndex is tlog-tiles' encoding of a tile index: zero-padded groups of
// three digits, all but the last prefixed with "x".
func c2spIndex(n uint64) string {
	s := fmt.Sprintf("%03d", n%1000)
	for n /= 1000; n > 0; n /= 1000 {
		s = fmt.Sprintf("x%03d/%s", n%1000, s)
	}
	return s
}

// sameTiles reports the first difference between two tile sets.
func sameTiles(got, want map[string][]byte) error {
	for _, p := range slices.Sorted(maps.Keys(want)) {
		g, ok := got[p]
		switch {
		case !ok:
			return fmt.Errorf("%s missing", p)
		case !bytes.Equal(g, want[p]):
			return fmt.Errorf("%s differs", p)
		}
	}
	for _, p := range slices.Sorted(maps.Keys(got)) {
		if _, ok := want[p]; !ok {
			return fmt.Errorf("%s extra", p)
		}
	}
	return nil
}
