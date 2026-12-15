package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"

	"github.com/go-viper/mapstructure/v2"
)

func DecoderConfig(c *mapstructure.DecoderConfig) {
	c.TagName = "json"
	c.Squash = true
	c.ErrorUnused = true
	hooks := []mapstructure.DecodeHookFunc{replaceList, decodeJSON}
	if c.DecodeHook != nil {
		hooks = slices.Insert(hooks, 0, c.DecodeHook)
	}
	c.DecodeHook = mapstructure.ComposeDecodeHookFunc(hooks...)
}

func replaceList(from, to reflect.Value) (any, error) {
	if to.Kind() == reflect.Slice && to.CanSet() {
		to.SetZero()
	}
	return from.Interface(), nil
}

func decodeJSON(from, to reflect.Value) (any, error) {
	if to.Kind() == reflect.Pointer || !reflect.PointerTo(to.Type()).Implements(unmarshalerType) {
		return from.Interface(), nil
	}
	data, err := json.Marshal(from.Interface())
	if err != nil {
		return nil, err
	}
	out := reflect.New(to.Type())
	if err := json.Unmarshal(data, out.Interface()); err != nil {
		return nil, err
	}
	return out.Elem().Interface(), nil
}

func checkMiseEnabled(settings map[string]any) error {
	mise, ok := settings["mise"].(map[string]any)
	if !ok {
		return nil
	}
	if _, ok := mise["enabled"]; !ok {
		return errors.New("mise: enabled is missing (want true or false)")
	}
	for _, key := range slices.Sorted(maps.Keys(mise)) {
		check, ok := mise[key].(map[string]any)
		if !ok {
			continue
		}
		if _, ok := check["enabled"]; !ok {
			return fmt.Errorf("mise.%s: enabled is missing (want true or false)", key)
		}
	}
	return nil
}
