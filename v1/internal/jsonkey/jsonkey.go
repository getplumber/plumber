// Package jsonkey gives the JSON keys of a Go struct.
package jsonkey

import (
	"cmp"
	"iter"
	"reflect"
	"slices"
	"strings"
)

func Fields(t reflect.Type) iter.Seq2[string, reflect.StructField] {
	return func(yield func(string, reflect.StructField) bool) {
		fields(t, nil, yield)
	}
}

func fields(t reflect.Type, index []int, yield func(string, reflect.StructField) bool) bool {
	for f := range t.Fields() {
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		f.Index = slices.Concat(index, f.Index)
		switch {
		case name == "-":
		case f.Anonymous && name == "":
			if !fields(f.Type, f.Index, yield) {
				return false
			}
		case !f.IsExported():
		default:
			if !yield(cmp.Or(name, f.Name), f) {
				return false
			}
		}
	}
	return true
}

func Join(prefix, key string) string {
	if prefix == "" {
		return key
	}
	return prefix + "." + key
}
