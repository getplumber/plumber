//go:build cli && corpus

package corpus

import (
	"encoding/json/v2"
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
)

const absent = "<absent>"

func readReport(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read the report: %w", err)
	}
	var report map[string]any
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	delete(report, "plumberConfig")
	leaves := map[string]string{}
	if err := flatten(leaves, "", report); err != nil {
		return nil, fmt.Errorf("flatten %s: %w", path, err)
	}
	return leaves, nil
}

var pointerEscaper = strings.NewReplacer("~", "~0", "/", "~1")

func flatten(leaves map[string]string, path string, v any) error {
	switch v := v.(type) {
	case map[string]any:
		if len(v) == 0 {
			leaves[path] = "{}"
		}
		for k, e := range v {
			if err := flatten(leaves, path+"/"+pointerEscaper.Replace(k), e); err != nil {
				return err
			}
		}
	case []any:
		if len(v) == 0 {
			leaves[path] = "[]"
		}
		for i, e := range v {
			if err := flatten(leaves, path+"/"+strconv.Itoa(i), e); err != nil {
				return err
			}
		}
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		leaves[path] = string(b)
	}
	return nil
}

type difference struct {
	key       string
	reference string
	candidate string
}

func (d difference) format(p pair) string {
	return fmt.Sprintf("%s:\n  %s: %s\n  %s: %s", d.key, p.reference.name, d.reference, p.candidate.name, d.candidate)
}

func diffLeaves(ref, cand map[string]string) []difference {
	paths := slices.Collect(maps.Keys(ref))
	for p := range cand {
		if _, ok := ref[p]; !ok {
			paths = append(paths, p)
		}
	}
	slices.Sort(paths)
	var diffs []difference
	for _, p := range paths {
		r, rok := ref[p]
		c, cok := cand[p]
		if rok && cok && r == c {
			continue
		}
		if !rok {
			r = absent
		}
		if !cok {
			c = absent
		}
		diffs = append(diffs, difference{key: p, reference: r, candidate: c})
	}
	return diffs
}
