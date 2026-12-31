package model

import (
	"fmt"
	"maps"
	"math"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

const maxMatrixRefs = 64

const maxMatrixRefLen = 1024

const maxMatrixJobs = 256

const maxNumberLen = 64

var (
	matrixExpr = regexp.MustCompile(`(?i)\$\{\{\s*matrix(?:\s*\.\s*[A-Za-z0-9_-]+|\s*\[\s*'[A-Za-z0-9_-]+'\s*\])+\s*\}\}`)
	matrixKey  = regexp.MustCompile(`[A-Za-z0-9_-]+`)
)

func expandMatrix(ref string, combinations func() []map[string]string, spend func(yamldoc.Copies) bool) []string {
	if !matrixExpr.MatchString(ref) {
		return nil
	}
	literal := matrixExpr.ReplaceAllString(ref, "")
	if strings.Contains(literal, "${{") {
		return nil
	}
	seen := map[string]bool{}
	for _, combo := range combinations() {
		missing, length := false, len(literal)
		r := matrixExpr.ReplaceAllStringFunc(ref, func(text string) string {
			v, ok := combo[matrixPath(text)]
			length += len(v)
			if missing = missing || !ok || length > maxMatrixRefLen; missing {
				return ""
			}
			return v
		})
		if missing || !spend(yamldoc.Copies{Values: 1, Text: len(r)}) {
			return nil
		}
		if r != "" {
			seen[r] = true
		}
		if len(seen) > maxMatrixRefs {
			return nil
		}
	}
	return slices.Sorted(maps.Keys(seen))
}

func matrixPath(expression string) string {
	keys := matrixKey.FindAllString(expression, -1)[1:]
	return strings.ToLower(strings.Join(keys, "."))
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
	excluded, included := matrixEntries(lowerKeys(matrix["exclude"])), matrixEntries(lowerKeys(matrix["include"]))
	delete(matrix, "exclude")
	delete(matrix, "include")
	axes := map[string][]any{}
	for key, value := range matrix {
		values, isList := lowerKeys(value).([]any)
		if !isList {
			values = []any{runtimeValue{}}
		}
		axes[strings.ToLower(key)] = values
	}
	spend := func(c yamldoc.Copies) bool { return f.spend(strategy.Line, c) }
	combos, ok := product(axes, spend)
	if !ok {
		return nil
	}
	for _, entry := range excluded {
		combos = slices.DeleteFunc(combos, func(combo map[string]any) bool {
			return matches(combo, entry)
		})
	}
	combos, ok = include(combos, included, axes, spend)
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

func lowerKeys(value any) any {
	switch value := value.(type) {
	case map[any]any:
		out := make(map[string]any, len(value))
		for k, v := range value {
			out[strings.ToLower(fmt.Sprint(k))] = lowerKeys(v)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(value))
		for k, v := range value {
			out[strings.ToLower(k)] = lowerKeys(v)
		}
		return out
	case []any:
		for i, v := range value {
			value[i] = lowerKeys(v)
		}
	}
	return value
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
		if strings.Contains(key, ".") {
			continue
		}
		name := prefix + key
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
		original, extra := maps.Clone(entry), maps.Clone(entry)
		maps.DeleteFunc(original, func(key string, _ any) bool { return axes[key] == nil })
		maps.DeleteFunc(extra, func(key string, _ any) bool { return axes[key] != nil })
		merged, copied := false, size(0, entry)
		for _, combo := range combos {
			if !matches(combo, original) {
				continue
			}
			if !spend(copied) {
				return nil, false
			}
			merged = true
			maps.Copy(combo, extra)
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
		if !holds(combo[k], v) {
			return false
		}
	}
	return true
}

func holds(value, entry any) bool {
	switch entry := entry.(type) {
	case map[string]any:
		inner, ok := value.(map[string]any)
		return ok && matches(inner, entry)
	case []any:
		list, ok := value.([]any)
		if !ok || len(list) < len(entry) {
			return false
		}
		for i, v := range entry {
			if !holds(list[i], v) {
				return false
			}
		}
		return true
	}
	return equal(value, entry)
}

func equal(a, b any) bool {
	x, isText := a.(string)
	y, areTexts := b.(string)
	if isText && areTexts {
		return strings.EqualFold(x, y)
	}
	return reflect.DeepEqual(a, b) || number(a) == number(b)
}

func number(v any) float64 {
	switch v := v.(type) {
	case nil:
		return 0
	case bool:
		if v {
			return 1
		}
		return 0
	case int:
		return float64(v)
	case int64:
		return float64(v)
	case uint64:
		return float64(v)
	case float64:
		return v
	case string:
		text := strings.TrimSpace(v)
		if text == "" {
			return 0
		}
		if len(text) > maxNumberLen {
			return math.NaN()
		}
		if n, err := strconv.ParseFloat(text, 64); err == nil {
			return n
		}
	}
	return math.NaN()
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
