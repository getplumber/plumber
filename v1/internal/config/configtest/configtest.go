// Package configtest changes and reads the configuration types for the tests.
package configtest

import (
	"reflect"
	"strings"

	"github.com/getplumber/plumber/v1/internal/jsonkey"
)

func EnableAll[T any](section *T) *T {
	enable(reflect.ValueOf(section))
	return section
}

func enable(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			enable(v.Elem())
		}
	case reflect.Struct:
		for field, value := range v.Fields() {
			switch {
			case !field.IsExported():
			case field.Name == "Enabled" && value.Kind() == reflect.Bool:
				value.SetBool(true)
			default:
				enable(value)
			}
		}
	default:
	}
}

func Disable(path string) string {
	keys := strings.Split(path, ".")
	return `{"` + strings.Join(keys, `": {"`) + `": {"enabled": false}` + strings.Repeat("}", len(keys))
}

func Keys[T any]() []string {
	var keys []string
	for key := range jsonkey.Fields(reflect.TypeFor[T]()) {
		keys = append(keys, key)
	}
	return keys
}
