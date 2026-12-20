// Copyright (c) 2025-2026 Truestamp, Inc.
// SPDX-License-Identifier: Apache-2.0

package ours

// vectors/merkle.json, as the repository's README.md defines it under "Known answers".
// Load reads it strictly: a member this file does not know, a hex string that is not
// lowercase, a hash that is not 32 bytes or a section that is empty fails the load, so
// the Go programs cannot drift from the file unnoticed.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// File is vectors/merkle.json.
type File struct {
	Description         string                                         `json:"description"`
	Constants           Constants                                      `json:"constants"`
	Trees               []Tree                                         `json:"trees"`
	InclusionAccepts    []InclusionAccept                              `json:"inclusion_accepts"`
	InclusionRefusals   []Refusal                                      `json:"inclusion_refusals"`
	ConsistencyAccepts  []ConsistencyAccept                            `json:"consistency_accepts"`
	ConsistencyRefusals []Refusal                                      `json:"consistency_refusals"`
	BinaryRefusals      []json.RawMessage                              `json:"binary_refusals"`
	HashText            *struct{ Accepts, Refusals []json.RawMessage } `json:"hash_text"`
}

type Constants struct {
	EmptyRoot          Hex    `json:"empty_root"`
	MaxInclusionPath   int    `json:"max_inclusion_path"`
	MaxConsistencyPath int    `json:"max_consistency_path"`
	MaxTreeSize        uint64 `json:"max_tree_size"`
}

// Tree is a tree over leaf data, with the root of every prefix and proofs into it.
type Tree struct {
	Name        string            `json:"name"`
	LeafDataHex []Hex             `json:"leaf_data_hex"`
	TreeSize    uint64            `json:"tree_size"`
	Root        Hex               `json:"root"`
	PrefixRoots []Hex             `json:"prefix_roots"`
	Inclusion   []InclusionCase   `json:"inclusion"`
	Consistency []ConsistencyCase `json:"consistency"`
}

type InclusionCase struct {
	LeafIndex     uint64    `json:"leaf_index"`
	TreeSize      uint64    `json:"tree_size"`
	InclusionPath []Hex     `json:"inclusion_path"`
	Subtrees      []Subtree `json:"subtrees"`
	BinaryHex     Hex       `json:"binary_hex"`
}

type ConsistencyCase struct {
	TreeSize1       uint64    `json:"tree_size_1"`
	TreeSize2       uint64    `json:"tree_size_2"`
	ConsistencyPath []Hex     `json:"consistency_path"`
	Subtrees        []Subtree `json:"subtrees"`
	BinaryHex       Hex       `json:"binary_hex"`
}

// Subtree is a perfect subtree, [level, index]: the 2^level leaves from index * 2^level.
type Subtree [2]uint64

type InclusionProof struct {
	LeafIndex     uint64 `json:"leaf_index"`
	TreeSize      uint64 `json:"tree_size"`
	InclusionPath []Hex  `json:"inclusion_path"`
}

type ConsistencyProof struct {
	TreeSize1       uint64 `json:"tree_size_1"`
	TreeSize2       uint64 `json:"tree_size_2"`
	ConsistencyPath []Hex  `json:"consistency_path"`
}

type InclusionAccept struct {
	Name string `json:"name"`
	Leaf struct {
		DataHex Hex `json:"data_hex"`
	} `json:"leaf"`
	Proof         InclusionProof `json:"proof"`
	MaxPathLength int            `json:"max_path_length"`
	Root          Hex            `json:"root"`
	BinaryHex     Hex            `json:"binary_hex"`
}

type ConsistencyAccept struct {
	Name          string           `json:"name"`
	OldRoot       Hex              `json:"old_root"`
	Proof         ConsistencyProof `json:"proof"`
	MaxPathLength int              `json:"max_path_length"`
	NewRoot       Hex              `json:"new_root"`
	BinaryHex     Hex              `json:"binary_hex"`
}

// Refusal is an input a verifier must refuse, naming why. Its leaf, old root and proof
// are kept as JSON: they are often of a type no verifier's API could take.
type Refusal struct {
	Name          string          `json:"name"`
	Leaf          json.RawMessage `json:"leaf"`
	OldRoot       json.RawMessage `json:"old_root"`
	Proof         json.RawMessage `json:"proof"`
	MaxPathLength int             `json:"max_path_length"`
	Error         string          `json:"error"`
	// Order marks a case about the order of two checks: its input fails both, and Error
	// is the one this library checks first.
	Order bool `json:"order"`
}

// Hex is bytes the file spells in lowercase hex.
type Hex []byte

func (h *Hex) UnmarshalJSON(raw []byte) error {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return fmt.Errorf("%s is not a JSON string", excerpt(raw))
	}
	b, ok := lowerHex(s)
	if !ok {
		return fmt.Errorf("%q is not lowercase hex", s)
	}
	*h = b
	return nil
}

func lowerHex(s string) ([]byte, bool) {
	b, err := hex.DecodeString(s)
	return b, err == nil && s == strings.ToLower(s)
}

// Load reads and checks vectors/merkle.json.
func Load(path string) (*File, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var f File
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("parse %s: %v", path, err)
	}
	if err := f.check(); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	return &f, nil
}

func (f *File) check() error {
	var errs []error
	bad := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	hash := func(what string, h Hex) {
		if len(h) != 32 {
			bad("%s: %d bytes, not 32", what, len(h))
		}
	}
	path := func(what string, p []Hex) {
		if p == nil {
			bad("%s: missing", what)
		}
		for i, n := range p {
			hash(fmt.Sprintf("%s[%d]", what, i), n)
		}
	}

	hash("constants.empty_root", f.Constants.EmptyRoot)
	if f.HashText == nil || len(f.HashText.Accepts) == 0 || len(f.HashText.Refusals) == 0 {
		bad("hash_text: missing or empty")
	}
	for name, n := range map[string]int{
		"trees": len(f.Trees), "inclusion_accepts": len(f.InclusionAccepts),
		"inclusion_refusals": len(f.InclusionRefusals), "consistency_accepts": len(f.ConsistencyAccepts),
		"consistency_refusals": len(f.ConsistencyRefusals), "binary_refusals": len(f.BinaryRefusals),
	} {
		if n == 0 {
			bad("%s: missing or empty", name)
		}
	}

	for _, t := range f.Trees {
		w := "tree " + t.Name
		if t.Name == "" || t.LeafDataHex == nil {
			bad("%s: name or leaf_data_hex missing", w)
		}
		if t.TreeSize != uint64(len(t.LeafDataHex)) || len(t.PrefixRoots) != len(t.LeafDataHex)+1 {
			bad("%s: tree_size %d, %d leaves, %d prefix roots", w, t.TreeSize, len(t.LeafDataHex), len(t.PrefixRoots))
		}
		hash(w+" root", t.Root)
		if n := len(t.LeafDataHex); len(t.PrefixRoots) == n+1 && !bytes.Equal(t.Root, t.PrefixRoots[n]) {
			bad("%s: root %x is not prefix_roots[%d] %x", w, []byte(t.Root), n, []byte(t.PrefixRoots[n]))
		}
		for i, r := range t.PrefixRoots {
			hash(fmt.Sprintf("%s prefix_roots[%d]", w, i), r)
		}
		for _, c := range t.Inclusion {
			if c.LeafIndex >= c.TreeSize || c.TreeSize > t.TreeSize || c.Subtrees == nil {
				bad("%s: inclusion %d of %d out of the tree, or without subtrees", w, c.LeafIndex, c.TreeSize)
			}
			path(fmt.Sprintf("%s inclusion %d", w, c.LeafIndex), c.InclusionPath)
		}
		for _, c := range t.Consistency {
			if c.TreeSize1 == 0 || c.TreeSize1 > c.TreeSize2 || c.TreeSize2 > t.TreeSize || c.Subtrees == nil {
				bad("%s: consistency %d to %d out of the tree, or without subtrees", w, c.TreeSize1, c.TreeSize2)
			}
			path(fmt.Sprintf("%s consistency %d %d", w, c.TreeSize1, c.TreeSize2), c.ConsistencyPath)
		}
	}
	for _, a := range f.InclusionAccepts {
		hash(a.Name+" root", a.Root)
		path(a.Name+" inclusion_path", a.Proof.InclusionPath)
		if a.Leaf.DataHex == nil {
			bad("%s: leaf.data_hex missing", a.Name)
		}
	}
	for _, a := range f.ConsistencyAccepts {
		hash(a.Name+" old_root", a.OldRoot)
		hash(a.Name+" new_root", a.NewRoot)
		path(a.Name+" consistency_path", a.Proof.ConsistencyPath)
	}
	for _, r := range f.InclusionRefusals {
		if r.Name == "" || r.Error == "" || len(r.OldRoot) != 0 {
			bad("inclusion refusal %q: name or error missing, or an old_root", r.Name)
		}
	}
	for _, r := range f.ConsistencyRefusals {
		if r.Name == "" || r.Error == "" || len(r.Leaf) != 0 {
			bad("consistency refusal %q: name or error missing, or a leaf", r.Name)
		}
	}
	return errors.Join(errs...)
}

// The members of a refusal, read as far as an implementation's API can take them.

// refusalLeaf is a refusal's leaf: its data, or a leaf hash of any length.
func refusalLeaf(raw json.RawMessage) (data, leafHash []byte, ok bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil || len(m) != 1 {
		return nil, nil, false
	}
	if d, found := m["data_hex"]; found {
		b, ok := hexString(d)
		return b, nil, ok
	}
	if h, found := m["leaf_hash"]; found {
		b, ok := hexString(h)
		return nil, b, ok
	}
	return nil, nil, false
}

// hexString is a JSON string of lowercase hex, of any length, as bytes. null is not a
// string: json.Unmarshal would leave it as "".
func hexString(raw json.RawMessage) ([]byte, bool) {
	var s string
	if t := bytes.TrimSpace(raw); len(t) == 0 || t[0] != '"' || json.Unmarshal(t, &s) != nil {
		return nil, false
	}
	return lowerHex(s)
}

// refusalProof reads the integer members and the path of a refusal's proof. ok is false
// when the proof is not an object, a member is not an integer in 0..2^64-1, or the path is
// not a list of hex strings: values a Go API of uint64 and [][]byte cannot take.
func refusalProof(raw json.RawMessage, ints []string, pathMember string) (n []uint64, path [][]byte, ok bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil, nil, false
	}
	for _, member := range ints {
		v, isUint := jsonUint(m[member])
		if !isUint {
			return nil, nil, false
		}
		n = append(n, v)
	}
	var items []json.RawMessage
	if json.Unmarshal(m[pathMember], &items) != nil || items == nil {
		return nil, nil, false
	}
	path = make([][]byte, len(items))
	for i, it := range items {
		b, isHex := hexString(it)
		if !isHex {
			return nil, nil, false
		}
		path[i] = b
	}
	return n, path, true
}

var jsonIntegerRE = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)

// jsonUint is a JSON integer in 0..2^64-1.
func jsonUint(raw json.RawMessage) (uint64, bool) {
	t := strings.TrimSpace(string(raw))
	if !jsonIntegerRE.MatchString(t) {
		return 0, false
	}
	n, err := strconv.ParseUint(t, 10, 64)
	return n, err == nil
}

func excerpt(raw []byte) string {
	t := strings.TrimSpace(string(raw))
	if len(t) > 40 {
		t = t[:40] + "..."
	}
	return t
}
