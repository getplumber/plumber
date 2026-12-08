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

// maxMatrixRefs bounds the expansion of a reference built from matrix
// values: past it the reference is left unresolved, not listed as a
// combinatorial set of images.
const maxMatrixRefs = 64

// maxMatrixJobs is the most combinations GitHub runs for one matrix. A
// matrix that declares more doesn't run, and is not read.
const maxMatrixJobs = 256

// matrixValueExpr matches one `${{ matrix.KEY }}` expression. GitHub
// matches context and variable names without regard to case.
var matrixValueExpr = regexp.MustCompile(`(?i)\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}`)

// expandMatrixRef returns ref once per matrix combination, with every
// `${{ matrix.KEY }}` replaced by that combination's value for KEY, looked up
// in lowercase as matrixCombinations stores it, sorted and without
// duplicates. It returns nil when nothing can be resolved: ref holds no
// matrix value, or another expression, a combination has no literal for a
// key ref uses, or there are more than maxMatrixRefs distinct references.
func expandMatrixRef(ref string, combos []map[string]string) []string {
	if !matrixValueExpr.MatchString(ref) || len(combos) == 0 {
		return nil
	}
	// An expression left once the matrix values are taken out is decided at
	// run time.
	if strings.Contains(matrixValueExpr.ReplaceAllString(ref, ""), "${{") {
		return nil
	}
	seen := map[string]bool{}
	for _, combo := range combos {
		missing := false
		r := matrixValueExpr.ReplaceAllStringFunc(ref, func(expr string) string {
			v, ok := combo[strings.ToLower(matrixValueExpr.FindStringSubmatch(expr)[1])]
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

// runtimeValue stands for a matrix value decided at run time, a list
// written as an expression: it equals no literal.
type runtimeValue struct{}

// matrixCombinations reads `strategy.matrix` of the job's strategy node
// (nil when the job has none) into the combinations GitHub runs, each as
// the scalar values of its keys. It follows GitHub's rules: the cartesian
// product of the matrix's lists, without the combinations an `exclude`
// entry matches; then each `include` entry is merged into every original
// combination none of whose original values it would change, or runs as a
// combination of its own when it matches none. A value that is not a plain
// scalar (a list, a map, an expression) is left out of its combination, so a
// reference that uses it stays unresolved. It returns nil when the matrix
// is not a literal mapping (`${{ fromJSON(...) }}`) or declares more than
// maxMatrixJobs combinations. Its keys are lowercased, since GitHub
// matches matrix variable names without regard to case.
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
		for k, v := range combo {
			if s, ok := matrixScalar(v); ok {
				r[strings.ToLower(k)] = s
			}
		}
		out = append(out, r)
	}
	return out
}

// include merges each `include` entry into every combination none of whose
// values for axes it would change, and adds the entries that match none as
// combinations of their own.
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

// product returns the cartesian product of the lists of axes in matrix. ok
// is false past maxMatrixJobs combinations.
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

// matches reports whether combo has the value of entry for every key of
// entry, or only for the keys in only when it is not nil.
func matches(combo, entry map[string]any, only []string) bool {
	for k, v := range entry {
		if (only == nil || slices.Contains(only, k)) && !reflect.DeepEqual(combo[k], v) {
			return false
		}
	}
	return true
}

// matrixEntries returns the mappings an `include` or `exclude` list holds.
// Anything else in the list is skipped.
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

// matrixScalar renders a matrix value that is a plain scalar, as GitHub
// reads it: an unquoted 3.10 is the number 3.1.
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
