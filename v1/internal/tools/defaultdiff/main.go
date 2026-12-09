// Command defaultdiff writes docs/default-config-diff.md, which says how v1's
// built-in default configuration (config.Default in pkg/config) differs from
// the old CLI's (defaultConfig/.plumber.yaml). Run it with
// `make -C v1 default-config-diff`.
//
// v1 renames every key: a control moves from <provider>.controls.<name> to
// its path, <provider>.<topic>.<name>, and every key becomes snake_case. The
// tool applies those renames to the old default, then compares the two
// entry by entry, both read as JSON, so comments, quoting and number types
// don't show. Every changed or new entry needs a note in notes.go that says why;
// the command fails without one.
//
// The tool only serves the refactoring. It is deleted at the switch (step 15
// of docs/project-structure.md), with the document and its make target.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"reflect"
	"slices"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/tools/textdiff"
	"github.com/getplumber/plumber/v1/pkg/config"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "defaultdiff:", err)
		os.Exit(1)
	}
}

// run parses args, reads the old default, takes v1's and writes the document.
func run(args []string) error {
	flags := flag.NewFlagSet("defaultdiff", flag.ContinueOnError)
	flags.SetOutput(io.Discard) // run returns the parse error; main prints it
	v0Path := flags.String("v0", "../defaultConfig/.plumber.yaml", "default configuration of the old CLI")
	out := flags.String("o", "docs/default-config-diff.md", "document to write")
	if err := flags.Parse(args); err != nil {
		return err
	}
	v0, oldKeys, err := loadV0(*v0Path)
	if err != nil {
		return err
	}
	v1, err := loadV1(config.Default())
	if err != nil {
		return err
	}
	doc, err := render(v0, v1, oldKeys, notes())
	if err != nil {
		return err
	}
	return os.WriteFile(*out, []byte(doc), 0o644) //nolint:gosec // a docs file, readable by everyone
}

// readYAML decodes a YAML file into a map.
func readYAML(path string) (map[string]any, error) {
	data, err := os.ReadFile(path) //nolint:gosec // a path of a flag, given by whoever runs the tool
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return doc, nil
}

// loadV1 returns the entries of a v1 configuration, read as JSON.
func loadV1(c *config.Config) (map[string]any, error) {
	doc, err := asJSON(c)
	if err != nil {
		return nil, err
	}
	m, ok := doc.(map[string]any)
	if !ok {
		return nil, errors.New("the configuration is not a JSON object")
	}
	return splitV1(m)
}

// splitV1 returns the entries of a v1 document: one per control, keyed by
// <provider>.<path>, and one per other top-level key.
func splitV1(doc map[string]any) (map[string]any, error) {
	out := map[string]any{}
	for k, v := range doc {
		if k != "github" && k != "gitlab" {
			out[k] = v
			continue
		}
		topics, ok := v.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s is not a mapping", k)
		}
		for topic, controls := range topics {
			cs, ok := controls.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("%s.%s is not a mapping", k, topic)
			}
			for name, c := range cs {
				out[k+"."+topic+"."+name] = c
			}
		}
	}
	return out, nil
}

// loadV0 returns the entries of the old default with v1's keys, read as JSON
// like v1's, and the old key of each entry whose key changed.
func loadV0(path string) (entries map[string]any, oldKeys map[string]string, err error) {
	doc, err := readYAML(path)
	if err != nil {
		return nil, nil, err
	}
	entries, oldKeys = map[string]any{}, map[string]string{}
	for k, v := range doc {
		names, isProvider := controlPaths[k]
		if !isProvider {
			key := snake(k)
			if entries[key], err = asJSON(snakeKeys(v)); err != nil {
				return nil, nil, fmt.Errorf("%s: %s: %w", path, k, err)
			}
			if key != k {
				oldKeys[key] = k
			}
			continue
		}
		section, ok := v.(map[string]any)
		if !ok {
			return nil, nil, fmt.Errorf("%s: %s is not a mapping", path, k)
		}
		controls, ok := section["controls"].(map[string]any)
		if !ok {
			return nil, nil, fmt.Errorf("%s: %s.controls is not a mapping", path, k)
		}
		for name, c := range controls {
			p, ok := names[name]
			if !ok {
				return nil, nil, fmt.Errorf("names.go: no v1 path for %s.controls.%s", k, name)
			}
			if entries[k+"."+p], err = asJSON(snakeKeys(c)); err != nil {
				return nil, nil, fmt.Errorf("%s: %s.controls.%s: %w", path, k, name, err)
			}
			oldKeys[k+"."+p] = k + ".controls." + name
		}
	}
	return entries, oldKeys, nil
}

// asJSON returns v as encoding/json reads it back, so a YAML integer and a
// Go float64 compare equal.
func asJSON(v any) (any, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out any
	err = json.Unmarshal(data, &out)
	return out, err
}

// snakeKeys returns v with every mapping key in snake_case.
func snakeKeys(v any) any {
	switch v := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, e := range v {
			out[snake(k)] = snakeKeys(e)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, e := range v {
			out[i] = snakeKeys(e)
		}
		return out
	default:
		return v
	}
}

// snake turns a camelCase key into snake_case, keeping a run of capitals
// together (preventEditingApprovalRulesInMR is
// prevent_editing_approval_rules_in_mr), with the renames of fieldRenames.
func snake(s string) string {
	if r, ok := fieldRenames[s]; ok {
		return r
	}
	rs := []rune(s)
	var b strings.Builder
	for i, r := range rs {
		if !unicode.IsUpper(r) {
			b.WriteRune(r)
			continue
		}
		afterLower := i > 0 && (unicode.IsLower(rs[i-1]) || unicode.IsDigit(rs[i-1]))
		endsRun := i > 0 && unicode.IsUpper(rs[i-1]) && i+1 < len(rs) && unicode.IsLower(rs[i+1])
		if afterLower || endsRun {
			b.WriteByte('_')
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

// render writes the document. It fails when a changed or new entry has no
// note, or a note names an entry that is neither.
func render(v0, v1 map[string]any, oldKeys, notes map[string]string) (string, error) {
	changed, added, same, onlyV0 := textdiff.Classify(v0, v1, reflect.DeepEqual)
	if err := textdiff.CheckNotes(slices.Concat(changed, added), notes); err != nil {
		return "", err
	}

	var b strings.Builder
	b.WriteString(header)
	fmt.Fprintf(&b, "| Changed | New in v1 | Identical | Only in v0 |\n|---|---|---|---|\n| %d | %d | %d | %d |\n",
		len(changed), len(added), len(same), len(onlyV0))

	b.WriteString("\n## Changed\n")
	if len(changed) == 0 {
		b.WriteString("\nNone.\n")
	}
	for _, k := range changed {
		if err := writeChanged(&b, k, oldKeys[k], v0[k], v1[k], notes[k]); err != nil {
			return "", err
		}
	}

	b.WriteString("\n## New in v1\n")
	if len(added) == 0 {
		b.WriteString("\nNone.\n")
	}
	for _, k := range added {
		if err := writeAdded(&b, k, v1[k], notes[k]); err != nil {
			return "", err
		}
	}

	b.WriteString("\n## Identical\n\nThe same values under v1's key. The v0 key follows when it differs.\n\n")
	writeKeys(&b, same, oldKeys)

	b.WriteString("\n## Only in v0\n\n")
	writeKeys(&b, onlyV0, oldKeys)
	return b.String(), nil
}

const header = `# Default configuration: v0 and v1

<!-- Generated by ` + "`make -C v1 default-config-diff`" + ` (internal/tools/defaultdiff). Don't edit it
by hand: change the defaults in pkg/config or a note in internal/tools/defaultdiff/notes.go, then
regenerate. -->

How v1's built-in default configuration (` + "`config.Default()`" + `, written in Go in ` + "`pkg/config`" + `)
differs from the old CLI's (` + "`defaultConfig/.plumber.yaml`" + `). v1 renames every key: a control moves
from ` + "`<provider>.controls.<name>`" + ` to its path, ` + "`<provider>.<topic>.<name>`" + `, and every key
becomes snake_case ([feature-inventory.md](feature-inventory.md#key-names-in-v1)). The old default is
compared after those renames, one entry per control and per other top-level key. Both sides are read
as JSON, the way v1 writes its default, so comments and quoting don't show. v1 leaves out the keys it
doesn't set (a nil list or pointer, an empty expression, a zero ` + "`analyze`" + ` option).

A sync from ` + "`main`" + ` that changes the old default turns this document's test red: copy the
change into v1's Go default, or add a note.

This document goes away at the switch (step 15 of
[project-structure.md](project-structure.md#rewrite-order)).

`

// marshal writes v as YAML.
func marshal(v any) (string, error) {
	if v == nil {
		return "", errors.New("an entry has no value")
	}
	out, err := yaml.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func writeChanged(b *strings.Builder, key, oldKey string, old, cur any, note string) error {
	o, err := marshal(old)
	if err != nil {
		return fmt.Errorf("%s: %w", key, err)
	}
	c, err := marshal(cur)
	if err != nil {
		return fmt.Errorf("%s: %w", key, err)
	}
	fmt.Fprintf(b, "\n### %s\n\n", key)
	if oldKey != "" {
		fmt.Fprintf(b, "v0: `%s`\n\n", oldKey)
	}
	fmt.Fprintf(b, "%s\n\n", note)
	textdiff.Write(b, o, c)
	return nil
}

func writeAdded(b *strings.Builder, key string, cur any, note string) error {
	c, err := marshal(cur)
	if err != nil {
		return fmt.Errorf("%s: %w", key, err)
	}
	fmt.Fprintf(b, "\n### %s\n\n%s\n\n```yaml\n%s```\n", key, note, c)
	return nil
}

// writeKeys lists keys, each with its v0 key when it differs.
func writeKeys(b *strings.Builder, keys []string, oldKeys map[string]string) {
	if len(keys) == 0 {
		b.WriteString("None.\n")
		return
	}
	for _, k := range keys {
		if old := oldKeys[k]; old != "" {
			fmt.Fprintf(b, "- `%s` (v0: `%s`)\n", k, old)
		} else {
			fmt.Fprintf(b, "- `%s`\n", k)
		}
	}
}
