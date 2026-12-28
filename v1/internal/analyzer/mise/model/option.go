package model

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/getplumber/plumber/v1/internal/tomldoc"
)

const maxOptionDepth = 8

type Option struct {
	Path  []string
	Value string
	Line  int
}

func SplitOptions(name string, line int) (bare string, options []Option) {
	bare, inside, found := strings.Cut(name, "[")
	inside, closed := strings.CutSuffix(inside, "]")
	if !found || !closed {
		return name, nil
	}
	values := writtenOptions(inside)
	if doc, err := tomldoc.Parse([]byte("options = {" + inside + "}")); err == nil {
		values = table(doc.Values, "options")
	}
	return bare, readOptions(values, func(...string) int { return line })
}

func writtenOptions(inside string) map[string]any {
	out := map[string]any{}
	last := ""
	for part := range strings.SplitSeq(inside, ",") {
		name, value, found := strings.Cut(part, "=")
		if !found {
			if last != "" {
				out[last] = text(out[last]) + "," + part
			}
			continue
		}
		last = strings.TrimSpace(name)
		out[last] = strings.Trim(strings.TrimSpace(value), `'"`)
	}
	return out
}

func readOptions(values map[string]any, line func(path ...string) int) []Option {
	var out []Option
	var read func(value any, path, at []string)
	read = func(value any, path, at []string) {
		if len(at) > maxOptionDepth {
			return
		}
		switch v := value.(type) {
		case string:
			out = append(out, Option{Path: slices.Clone(path), Value: v, Line: line(at...)})
		case []any:
			for i, item := range v {
				read(item, path, append(at, strconv.Itoa(i)))
			}
		case map[string]any:
			for _, key := range slices.Sorted(maps.Keys(v)) {
				read(v[key], append(path, key), append(at, key))
			}
		}
	}
	read(values, nil, nil)
	return out
}
