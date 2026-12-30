//go:build cli && e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

var update = flag.Bool("update", false, "write the golden file of each row instead of comparing it")

type golden struct {
	Command string `yaml:"command"`
	Exit    int    `yaml:"exit"`
	Report  string `yaml:"report"`
}

var requiredKeys = []string{"command", "exit", "report"}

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

func readReport(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read the report: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var report map[string]any
	if err := dec.Decode(&report); err != nil {
		return "", fmt.Errorf("parse %s: %w", path, err)
	}
	delete(report, "plumberConfig")
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		return "", fmt.Errorf("format %s: %w", path, err)
	}
	return b.String(), nil
}

func (g *golden) encode() ([]byte, error) {
	out := struct {
		Command string     `yaml:"command"`
		Exit    int        `yaml:"exit"`
		Report  *yaml.Node `yaml:"report"`
	}{g.Command, g.Exit, textNode(g.Report)}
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
	diffs = appendTextDiff(diffs, "report", got.Report, g.Report)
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
