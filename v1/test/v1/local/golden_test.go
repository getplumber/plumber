//go:build cli

package local

import (
	"bytes"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

var update = flag.Bool("update", false, "write the golden file of each row instead of comparing it")

type golden struct {
	Command string            `yaml:"command"`
	Exit    int               `yaml:"exit"`
	Stdout  string            `yaml:"stdout"`
	Stderr  string            `yaml:"stderr"`
	Files   map[string]string `yaml:"files,omitempty"`
}

var requiredKeys = []string{"command", "exit", "stdout", "stderr"}

func readGolden(path string) (*golden, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read the golden file: %w", err)
	}
	var g golden
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&g); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	var keys map[string]any
	if err := yaml.Unmarshal(data, &keys); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	for _, k := range requiredKeys {
		if _, ok := keys[k]; !ok {
			return nil, fmt.Errorf("%s: missing key %q", path, k)
		}
	}
	return &g, nil
}

func (g *golden) encode() ([]byte, error) {
	out := struct {
		Command string                `yaml:"command"`
		Exit    int                   `yaml:"exit"`
		Stdout  *yaml.Node            `yaml:"stdout"`
		Stderr  *yaml.Node            `yaml:"stderr"`
		Files   map[string]*yaml.Node `yaml:"files,omitempty"`
	}{g.Command, g.Exit, textNode(g.Stdout), textNode(g.Stderr), map[string]*yaml.Node{}}
	for p, text := range g.Files {
		out.Files[p] = textNode(text)
	}
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(out); err != nil {
		return nil, err
	}
	return b.Bytes(), enc.Close()
}

func textNode(text string) *yaml.Node {
	var n yaml.Node
	n.SetString(text)
	if strings.HasPrefix(text, "\n") {
		n.Style = yaml.DoubleQuotedStyle
	}
	return &n
}

func (g *golden) write(path string) error {
	data, err := g.encode()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func (g *golden) cmp(got *golden) string {
	var diffs []string
	if got.Command != g.Command {
		diffs = append(diffs, fmt.Sprintf("command: got %q, want %q", got.Command, g.Command))
	}
	if got.Exit != g.Exit {
		diffs = append(diffs, fmt.Sprintf("exit: got %d, want %d", got.Exit, g.Exit))
	}
	diffs = appendTextDiff(diffs, "stdout", got.Stdout, g.Stdout)
	diffs = appendTextDiff(diffs, "stderr", got.Stderr, g.Stderr)
	paths := slices.Concat(slices.Collect(maps.Keys(g.Files)), slices.Collect(maps.Keys(got.Files)))
	slices.Sort(paths)
	for _, p := range slices.Compact(paths) {
		gotData, inGot := got.Files[p]
		wantData, inWant := g.Files[p]
		switch {
		case !inGot:
			diffs = append(diffs, fmt.Sprintf("file %s: in the golden file but not in the row's outputFiles", p))
		case !inWant:
			diffs = append(diffs, fmt.Sprintf("file %s: in the row's outputFiles but not in the golden file", p))
		default:
			diffs = appendTextDiff(diffs, "file "+p, gotData, wantData)
		}
	}
	return strings.Join(diffs, "\n")
}

func appendTextDiff(diffs []string, field, got, want string) []string {
	if got == want {
		return diffs
	}
	wantLines, gotLines := strings.Split(want, "\n"), strings.Split(got, "\n")
	for i := range max(len(wantLines), len(gotLines)) {
		w, g := lineAt(wantLines, i), lineAt(gotLines, i)
		if w != g {
			return append(diffs, fmt.Sprintf("%s differs at line %d:\n  got:  %q\n  want: %q", field, i+1, g, w))
		}
	}
	return append(diffs, fmt.Sprintf("%s differs: got %d lines, want %d", field, len(gotLines), len(wantLines)))
}

func lineAt(lines []string, i int) string {
	if i < len(lines) {
		return lines[i]
	}
	return ""
}
