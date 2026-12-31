package model

import (
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

const maxMatrixRefs = 64

const maxMatrixJobs = 256

var (
	matrixValueExpr  = regexp.MustCompile(`(?i)\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}`)
	matrixNestedExpr = regexp.MustCompile(`(?i)\$\{\{\s*matrix\.([A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*)\s*\}\}`)
)

func expandMatrixRef(ref string, combinations func() []map[string]string) []string {
	return expandMatrix(matrixValueExpr, ref, combinations)
}

func expandMatrix(expr *regexp.Regexp, ref string, combinations func() []map[string]string) []string {
	if !expr.MatchString(ref) {
		return nil
	}
	if strings.Contains(expr.ReplaceAllString(ref, ""), "${{") {
		return nil
	}
	combos := combinations()
	if len(combos) == 0 {
		return nil
	}
	seen := map[string]bool{}
	for _, combo := range combos {
		missing := false
		r := expr.ReplaceAllStringFunc(ref, func(text string) string {
			v, ok := combo[strings.ToLower(expr.FindStringSubmatch(text)[1])]
			missing = missing || !ok
			return v
		})
		if missing {
			return nil
		}
		seen[r] = true
	}
	if len(seen) > maxMatrixRefs {
		return nil
	}
	return slices.Sorted(maps.Keys(seen))
}

type runtimeValue struct{}

func (f *File) combinations(strategy *yaml.Node) []map[string]string {
	if strategy == nil {
		return nil
	}
	var decoded struct {
		Matrix map[string]any `yaml:"matrix"`
	}
	if err := strategy.Decode(&decoded); err != nil || decoded.Matrix == nil {
		return nil
	}
	matrix := decoded.Matrix
	axes := map[string][]any{}
	for key, value := range matrix {
		if key == "include" || key == "exclude" {
			continue
		}
		values, isList := value.([]any)
		if !isList {
			values = []any{runtimeValue{}}
		}
		axes[key] = values
	}
	spend := func(c yamldoc.Copies) bool { return f.spend(strategy.Line, c) }
	combos, ok := product(axes, spend)
	if !ok {
		return nil
	}
	for _, entry := range matrixEntries(matrix["exclude"]) {
		combos = slices.DeleteFunc(combos, func(combo map[string]any) bool {
			return matches(combo, entry)
		})
	}
	combos, ok = include(combos, matrixEntries(matrix["include"]), axes, spend)
	if !ok || len(combos) > maxMatrixJobs {
		return nil
	}
	out := make([]map[string]string, 0, len(combos))
	for _, combo := range combos {
		r := make(map[string]string, len(combo))
		flatten(r, "", combo)
		out = append(out, r)
	}
	return out
}

func (f *File) spend(line int, c yamldoc.Copies) bool {
	copied := f.Copied.Plus(c)
	if copied.TooMany() {
		if f.over == 0 {
			f.over = line
		}
		return false
	}
	f.Copied = copied
	return true
}

func flatten(into map[string]string, prefix string, values map[string]any) {
	for key, value := range values {
		name := prefix + strings.ToLower(key)
		if inner, ok := value.(map[string]any); ok {
			flatten(into, name+".", inner)
		} else if s, ok := matrixScalar(value); ok {
			into[name] = s
		}
	}
}

func include(combos, entries []map[string]any, axes map[string][]any, spend func(yamldoc.Copies) bool) (all []map[string]any, ok bool) {
	var added []map[string]any
	for _, entry := range entries {
		original := maps.Clone(entry)
		maps.DeleteFunc(original, func(key string, _ any) bool { return axes[key] == nil })
		merged, copied := false, size(0, entry)
		for _, combo := range combos {
			if !matches(combo, original) {
				continue
			}
			if !spend(copied) {
				return nil, false
			}
			merged = true
			maps.Copy(combo, entry)
		}
		if !merged && !spend(copied) {
			return nil, false
		}
		if !merged {
			added = append(added, entry)
		}
	}
	return append(combos, added...), true
}

func product(axes map[string][]any, spend func(yamldoc.Copies) bool) (combos []map[string]any, ok bool) {
	if len(axes) == 0 {
		return nil, true
	}
	names := slices.Sorted(maps.Keys(axes))
	jobs := 1
	for _, name := range names {
		if jobs *= len(axes[name]); jobs > maxMatrixJobs {
			return nil, false
		}
	}
	var copied yamldoc.Copies
	for name, values := range axes {
		for _, v := range values {
			one, times := size(len(name), v), jobs/len(values)
			copied = copied.Plus(yamldoc.Copies{Values: times * one.Values, Text: times * one.Text})
		}
	}
	if !spend(copied) {
		return nil, false
	}
	combos = make([]map[string]any, jobs)
	for i := range combos {
		combos[i] = make(map[string]any, len(names))
		at := i
		for _, name := range slices.Backward(names) {
			values := axes[name]
			combos[i][name] = values[at%len(values)]
			at /= len(values)
		}
	}
	return combos, true
}

func size(path int, value any) yamldoc.Copies {
	out := yamldoc.Copies{Values: 1, Text: path}
	if inner, ok := value.(map[string]any); ok {
		for key, v := range inner {
			out = out.Plus(size(path+len(key), v))
		}
	}
	return out
}

func matches(combo, entry map[string]any) bool {
	for k, v := range entry {
		if !reflect.DeepEqual(combo[k], v) {
			return false
		}
	}
	return true
}

func matrixEntries(v any) []map[string]any {
	list, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []map[string]any
	for _, e := range list {
		if m, ok := e.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func matrixScalar(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		if strings.Contains(x, "${{") {
			return "", false
		}
		return x, true
	case int, int64, uint64, float64, bool:
		return fmt.Sprint(x), true
	}
	return "", false
}
