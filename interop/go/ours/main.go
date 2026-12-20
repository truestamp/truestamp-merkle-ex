// Copyright (c) 2025-2026 Truestamp, Inc.
// SPDX-License-Identifier: Apache-2.0

package ours

// What every program in interop/go/ shares: its command line, its result lines, and
// the regeneration of its fixture file.

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
)

// Program is one interop program: the implementation it checks, and its two checks.
type Program struct {
	// Name is the program's directory in interop/go/, and the name of its fixture,
	// vectors/interop/<Name>.json.
	Name string
	// ID is the implementation's <module>@<version>, on every OK and FAIL line.
	ID string
	// Fixtures regenerates the fixture file at path, writing it there first when write
	// is set, and checks the file. Ours checks the library's vectors/merkle.json at
	// path. Each returns the counts for its OK line, or its problems.
	Fixtures func(path string, write bool) (summary string, problems []string)
	Ours     func(path string) (summary string, problems []string)
}

// Main runs the program with the command line, and exits:
//
//	go run . -fixtures <path> [-write] [-ours <path>]
//
// -fixtures is required. Each phase, the fixture check and, with -ours, the check of
// the library's vectors, prints "OK <phase> <ID>: <counts>", or one line
// "FAIL <phase> <ID>: <problem>" per problem; a panic is one problem. A bad command
// line (an unknown or repeated flag, a missing, empty or flag-like path, a positional
// argument) prints one line "FAIL usage: <reason>". The exit status is 0 when
// everything passed, and 1 otherwise; -h prints the usage to stderr and exits 0.
func Main(p Program) { os.Exit(p.run(os.Args[1:], os.Stdout, os.Stderr)) }

// run is Main without the exit: it returns the exit status.
func (p Program) run(args []string, stdout, stderr io.Writer) (status int) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintln(stdout, "FAIL usage: internal error: "+oneLine(fmt.Sprint(r)))
			status = 1
		}
	}()
	var fixtures, oursPath pathFlag
	var write onceBool
	fs := flag.NewFlagSet(p.Name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Var(&fixtures, "fixtures", "")
	fs.Var(&write, "write", "")
	fs.Var(&oursPath, "ours", "")
	err := fs.Parse(args)
	switch {
	case errors.Is(err, flag.ErrHelp):
		fmt.Fprintf(stderr, usage, p.Name)
		return 0
	case err == nil && fs.NArg() > 0:
		err = fmt.Errorf("unexpected argument %q", fs.Arg(0))
	case err == nil && !fixtures.set:
		err = errors.New("-fixtures <path> is required")
	}
	if err != nil {
		fmt.Fprintln(stdout, "FAIL usage: "+oneLine(err.Error()))
		return 1
	}

	ok := phase(stdout, "fixtures", p.ID, func() (string, []string) { return p.Fixtures(fixtures.value, write.value) })
	if oursPath.set {
		ok = phase(stdout, "ours", p.ID, func() (string, []string) { return p.Ours(oursPath.value) }) && ok
	}
	if !ok {
		return 1
	}
	return 0
}

const usage = `usage: go run . -fixtures <path> [-write] [-ours <path>]

  -fixtures <path>  the fixture file, vectors/interop/%[1]s.json (required)
  -write            regenerate the fixture file, then check it
  -ours <path>      also check the library's own vectors, vectors/merkle.json

From interop/go/%[1]s/ in the truestamp-merkle-ex repository:

  go run . -fixtures ../../../vectors/interop/%[1]s.json -ours ../../../vectors/merkle.json
`

// pathFlag is a path given once, neither empty nor a flag: in "-ours -write" the path
// is missing.
type pathFlag struct {
	value string
	set   bool
}

func (p *pathFlag) String() string { return p.value }

func (p *pathFlag) Set(s string) error {
	switch {
	case p.set:
		return errors.New("given more than once")
	case s == "":
		return errors.New("needs a non-empty path")
	case strings.HasPrefix(s, "-"):
		return errors.New("needs a path, not a flag (write ./-name for a file whose name starts with -)")
	}
	p.value, p.set = s, true
	return nil
}

// onceBool is a boolean flag given at most once.
type onceBool struct{ value, set bool }

func (b *onceBool) IsBoolFlag() bool { return true }
func (b *onceBool) String() string   { return strconv.FormatBool(b.value) }

func (b *onceBool) Set(s string) error {
	v, err := strconv.ParseBool(s)
	switch {
	case b.set:
		return errors.New("given more than once")
	case err != nil:
		return errors.New("not true or false")
	}
	b.value, b.set = v, true
	return nil
}

// maxFails caps the FAIL lines one phase prints; one more line counts the rest.
const maxFails = 50

// phase runs one phase of a program and prints its result: the line
// "OK <name> <id>: <summary>", or one line "FAIL <name> <id>: <problem>" for each
// problem. A panic in check is one problem. It reports whether the phase passed.
func phase(w io.Writer, name, id string, check func() (summary string, problems []string)) bool {
	summary, problems := guarded(check)
	if len(problems) == 0 {
		fmt.Fprintf(w, "OK %s %s: %s\n", name, id, oneLine(summary))
		return true
	}
	if len(problems) > maxFails {
		problems = append(problems[:maxFails], fmt.Sprintf("and %d more", len(problems)-maxFails))
	}
	for _, p := range problems {
		fmt.Fprintf(w, "FAIL %s %s: %s\n", name, id, oneLine(p))
	}
	return false
}

func guarded(check func() (string, []string)) (summary string, problems []string) {
	defer func() {
		if r := recover(); r != nil {
			summary, problems = "", append(problems, fmt.Sprintf("internal error: %v", r))
		}
	}()
	return check()
}

// oneLine keeps a message on one output line.
func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// Linked fails unless the program is built with module at version, not replaced.
func Linked(module, version string) error {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return fmt.Errorf("no build info: cannot confirm the linked %s", module)
	}
	for _, d := range bi.Deps {
		if d.Path == module {
			if d.Version != version || d.Replace != nil {
				return fmt.Errorf("linked %s is %s (replace %v), want %s", module, d.Version, d.Replace, version)
			}
			return nil
		}
	}
	return fmt.Errorf("%s is not linked into this program", module)
}

// Encode is a fixture as the programs write it: JSON indented by two spaces, with no
// HTML escaping, and a final newline. The fixture types cannot fail to encode, so an
// error is a panic, which Main reports as a problem.
func Encode(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

// ReadFixture is the part of a fixture check that every program shares. With write
// it writes the regenerated bytes to path, unless they are over budget (0 is none).
// Then it reads the file at path and decodes it strictly into v; raw is nil when it
// cannot. problems says why, or where the file differs from the regenerated bytes,
// and whether it is over budget.
func ReadFixture(path string, regenerated []byte, write bool, budget int, v any) (raw []byte, problems []string) {
	if write {
		if budget > 0 && len(regenerated) > budget {
			return nil, []string{fmt.Sprintf("the regenerated fixture is %d bytes, over the %d-byte budget: not written", len(regenerated), budget)}
		}
		if err := os.WriteFile(path, regenerated, 0o644); err != nil {
			return nil, []string{"write: " + err.Error()}
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, []string{"read: " + err.Error()}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return nil, []string{fmt.Sprintf("parse %s: %v", path, err)}
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, []string{fmt.Sprintf("parse %s: data after the JSON object", path)}
	}
	if !bytes.Equal(raw, regenerated) {
		problems = append(problems, fmt.Sprintf("%s is not the regenerated fixture (rerun with -write): %s", path, diff(raw, regenerated)))
	}
	if budget > 0 && len(raw) > budget {
		problems = append(problems, fmt.Sprintf("%s is %d bytes, over the %d-byte budget", path, len(raw), budget))
	}
	return raw, problems
}

var nameRE = regexp.MustCompile(`^\s*"name": (".*"),?$`)

// diff says where file first differs from regenerated: the line and byte, the entry
// whose name comes last before it, and the text there.
func diff(file, regenerated []byte) string {
	fl, rl := strings.Split(string(file), "\n"), strings.Split(string(regenerated), "\n")
	for i := 0; i < len(fl) || i < len(rl); i++ {
		f, r := at(fl, i), at(rl, i)
		if f == r {
			continue
		}
		col := 0
		for col < len(f) && col < len(r) && f[col] == r[col] {
			col++
		}
		in := ""
		for j := i; j >= 0; j-- {
			if m := nameRE.FindStringSubmatch(at(rl, j)); m != nil {
				in = ", in " + m[1]
				break
			}
		}
		from := max(0, col-40)
		return fmt.Sprintf("line %d, byte %d%s: the file has %.100q, the regeneration %.100q", i+1, col+1, in, f[from:], r[from:])
	}
	return "only the newlines at the end differ"
}

func at(lines []string, i int) string {
	if i < len(lines) {
		return lines[i]
	}
	return ""
}
