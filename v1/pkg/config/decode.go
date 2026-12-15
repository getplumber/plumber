package config

import (
	"encoding/json"
	"reflect"
	"slices"

	"github.com/go-viper/mapstructure/v2"
)

func DecoderConfig(c *mapstructure.DecoderConfig) {
	c.TagName = "json"
	c.Squash = true
	c.ErrorUnused = true
	hooks := []mapstructure.DecodeHookFunc{replaceList}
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

func unmarshalMapstructure(value any, into json.Unmarshaler) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return into.UnmarshalJSON(data)
}
