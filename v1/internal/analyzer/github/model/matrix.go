package model

import (
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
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

func matrixCombinations(strategy *yaml.Node) []map[string]string {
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
	var axes []string
	for _, key := range slices.Sorted(maps.Keys(matrix)) {
		if key != "include" && key != "exclude" {
			axes = append(axes, key)
		}
	}
	combos, ok := product(matrix, axes)
	if !ok {
		return nil
	}
	for _, entry := range matrixEntries(matrix["exclude"]) {
		combos = slices.DeleteFunc(combos, func(combo map[string]any) bool {
			return matches(combo, entry, nil)
		})
	}
	combos = include(combos, matrixEntries(matrix["include"]), axes)
	if len(combos) > maxMatrixJobs {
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

func include(combos, entries []map[string]any, axes []string) []map[string]any {
	var added []map[string]any
	for _, entry := range entries {
		merged := false
		for _, combo := range combos {
			if matches(combo, entry, axes) {
				merged = true
				maps.Copy(combo, entry)
			}
		}
		if !merged {
			added = append(added, entry)
		}
	}
	return append(combos, added...)
}

func product(matrix map[string]any, axes []string) (combos []map[string]any, ok bool) {
	if len(axes) > 0 {
		combos = []map[string]any{{}}
	}
	for _, key := range axes {
		values, isList := matrix[key].([]any)
		if !isList {
			values = []any{runtimeValue{}}
		}
		if len(combos)*len(values) > maxMatrixJobs {
			return nil, false
		}
		next := make([]map[string]any, 0, len(combos)*len(values))
		for _, combo := range combos {
			for _, v := range values {
				r := maps.Clone(combo)
				r[key] = v
				next = append(next, r)
			}
		}
		combos = next
	}
	return combos, true
}

func matches(combo, entry map[string]any, only []string) bool {
	for k, v := range entry {
		if (only == nil || slices.Contains(only, k)) && !reflect.DeepEqual(combo[k], v) {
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
