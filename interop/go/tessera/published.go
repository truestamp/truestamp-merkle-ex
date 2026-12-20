// Copyright (c) 2025-2026 Truestamp, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

// Tessera's published test log (testdata/log, embedded): its signed
// checkpoints, the entries in its entry bundles, and its hash tiles. The
// checkpoints are opened as Tessera's client tests open them
// (client/client_test.go:50-72: formats/log.ParseCheckpoint with the log's
// note verifier), and the tiles are served to ProofBuilder at their
// layout.TilePath, as client_test.go:74-83 testLogFetcher and testLogTileFetcher do.

import (
	"bytes"
	"fmt"
	"io/fs"
	"strings"
	"sync"

	"github.com/transparency-dev/formats/log"
	"github.com/transparency-dev/tessera"
	"github.com/transparency-dev/tessera/api"
	"github.com/transparency-dev/tessera/api/layout"
	"golang.org/x/mod/sumdb/note"
)

type publishedLog struct {
	checkpoints []*log.Checkpoint // by size, 0 to 15
	entries     [][]byte          // the 15 entries' data
	leafHashes  [][]byte          // tessera.NewEntry(data).LeafHash()
	tiles       map[string][]byte // every published hash tile, by path under testdata/log/
}

var (
	publishedOnce sync.Once
	publishedVal  *publishedLog
	publishedErr  error
)

// published reads and checks the published log once.
func published() (*publishedLog, error) {
	publishedOnce.Do(func() { publishedVal, publishedErr = readPublished() })
	return publishedVal, publishedErr
}

func readPublished() (*publishedLog, error) {
	read := func(p string) ([]byte, error) { return testdataFS.ReadFile("testdata/log/" + p) }
	v, err := note.NewVerifier(testLogPublicKey)
	if err != nil {
		return nil, fmt.Errorf("NewVerifier: %v", err)
	}
	pl := &publishedLog{tiles: map[string][]byte{}}
	n := len(buildLogLeaves)

	// checkpoint.0 to checkpoint.15, written by build_log.sh:17 and :23-24.
	for size := 0; size <= n; size++ {
		raw, err := read(fmt.Sprintf("checkpoint.%d", size))
		if err != nil {
			return nil, err
		}
		cp, _, _, err := log.ParseCheckpoint(raw, testOrigin, v)
		if err != nil {
			return nil, fmt.Errorf("checkpoint.%d: ParseCheckpoint: %v", size, err)
		}
		if cp.Size != uint64(size) {
			return nil, fmt.Errorf("checkpoint.%d has size %d", size, cp.Size)
		}
		pl.checkpoints = append(pl.checkpoints, cp)
	}
	if latest, err := read(layout.CheckpointPath); err != nil {
		return nil, err
	} else if last, _ := read(fmt.Sprintf("checkpoint.%d", n)); !bytes.Equal(latest, last) {
		return nil, fmt.Errorf("checkpoint is not checkpoint.%d", n)
	}

	// The entries, from the last entry bundle; build_log.sh:20 names them.
	raw, err := read(layout.EntriesPath(0, uint8(n)))
	if err != nil {
		return nil, err
	}
	var bundle api.EntryBundle
	if err := bundle.UnmarshalText(raw); err != nil {
		return nil, fmt.Errorf("%s: %v", layout.EntriesPath(0, uint8(n)), err)
	}
	if len(bundle.Entries) != n {
		return nil, fmt.Errorf("%s has %d entries, want %d", layout.EntriesPath(0, uint8(n)), len(bundle.Entries), n)
	}
	for i, e := range bundle.Entries {
		if string(e) != buildLogLeaves[i] {
			return nil, fmt.Errorf("entry %d is %q, build_log.sh:20 has %q", i, e, buildLogLeaves[i])
		}
		pl.entries = append(pl.entries, e)
		pl.leafHashes = append(pl.leafHashes, tessera.NewEntry(e).LeafHash())
	}

	err = fs.WalkDir(testdataFS, "testdata/log/tile", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasPrefix(path, "testdata/log/tile/entries/") {
			return err
		}
		raw, err := testdataFS.ReadFile(path)
		pl.tiles[strings.TrimPrefix(path, "testdata/log/")] = raw
		return err
	})
	if err != nil {
		return nil, err
	}
	return pl, nil
}

// server serves the published tiles, as client_test.go:81-83 does.
func (pl *publishedLog) server() *tileServer { return newTileServer(pl.tiles) }

// checkPublishedLog reproduces the published log from its entries: every entry
// bundle with Tessera's bundle encoding (entry.go:87-105), every hash tile and
// every checkpoint root with Tessera's integration (tiles.go).
func (c *checker) checkPublishedLog() {
	pl, err := published()
	if err != nil {
		c.fail("published log: %v", err)
		return
	}
	c.checkpoints = len(pl.checkpoints)
	for size := 1; size <= len(pl.entries); size++ {
		path := layout.EntriesPath(0, uint8(size))
		var want []byte
		for i, e := range pl.entries[:size] {
			want = append(want, tessera.NewEntry(e).MarshalBundleData(uint64(i))...)
		}
		if got, err := testdataFS.ReadFile("testdata/log/" + path); err != nil || !bytes.Equal(got, want) {
			c.fail("published log: %s is not the bundle of the first %d entries (%v)", path, size, err)
		} else {
			c.bundles++
		}
	}
	for size, cp := range pl.checkpoints {
		l, err := integrate(pl.leafHashes[:size])
		if err != nil {
			c.fail("published log: integrate %d: %v", size, err)
			continue
		}
		if !bytes.Equal(l.root, cp.Hash) {
			c.fail("published log: checkpoint.%d root %x, integration gives %x", size, cp.Hash, l.root)
		}
		for path, t := range l.tiles {
			if got, ok := pl.tiles[path]; !ok || !bytes.Equal(got, t) {
				c.fail("published log: size %d tile %s is not the published one", size, path)
			} else {
				c.publishedTiles++
			}
		}
	}
	if c.publishedTiles != len(pl.tiles) {
		c.fail("published log: %d tiles reproduced of %d published", c.publishedTiles, len(pl.tiles))
	}
}
