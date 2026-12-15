package config

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"
)

type schema struct {
	keys map[string]*schema
}

var configSchema = sync.OnceValue(func() *schema {
	return schemaOf(reflect.TypeFor[Config]())
})

var unmarshalerType = reflect.TypeFor[json.Unmarshaler]()

func schemaOf(t reflect.Type) *schema {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct || reflect.PointerTo(t).Implements(unmarshalerType) {
		return nil
	}
	s := &schema{keys: map[string]*schema{}}
	for f := range t.Fields() {
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		switch {
		case name == "-":
		case f.Anonymous && name == "":
			maps.Copy(s.keys, schemaOf(f.Type).keys)
		case !f.IsExported():
		default:
			s.keys[cmp.Or(name, f.Name)] = schemaOf(f.Type)
		}
	}
	return s
}

func checkKeys(settings map[string]any) error {
	return configSchema().check(settings, "")
}

func (s *schema) check(value any, path string) error {
	if s == nil {
		return nil
	}
	switch v := value.(type) {
	case map[string]any:
		for _, key := range slices.Sorted(maps.Keys(v)) {
			name := joinPath(path, key)
			child, ok := s.keys[key]
			if !ok {
				return s.unknown(key, name)
			}
			if err := child.check(v[key], name); err != nil {
				return err
			}
		}
	case []any:
		for i, item := range v {
			if err := s.check(item, fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *schema) unknown(key, name string) error {
	valid := slices.Sorted(maps.Keys(s.keys))
	for _, k := range valid {
		if foldKey(k) == foldKey(key) {
			return fmt.Errorf("key %q must be snake_case: write %q", name, k)
		}
	}
	best, distance := "", 3
	for _, k := range valid {
		if d := editDistance(key, k); d < distance {
			best, distance = k, d
		}
	}
	if best != "" {
		return fmt.Errorf("unknown key %q: did you mean %q?", name, best)
	}
	return fmt.Errorf("unknown key %q (valid keys here: %s)", name, strings.Join(valid, ", "))
}

func joinPath(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

func foldKey(k string) string {
	return strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(k))
}

func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := range len(a) {
		cur := make([]int, len(b)+1)
		cur[0] = i + 1
		for j := range len(b) {
			cost := 1
			if a[i] == b[j] {
				cost = 0
			}
			cur[j+1] = min(prev[j+1]+1, cur[j]+1, prev[j]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}
