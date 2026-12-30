package config

import (
	"encoding/json"
	"fmt"
	"math"
	"reflect"

	"github.com/go-viper/mapstructure/v2"
)

func DecoderConfig(c *mapstructure.DecoderConfig) {
	c.TagName = "json"
	c.Squash = true
	c.ErrorUnused = true
	c.WeaklyTypedInput = false
	c.DecodeHook = mapstructure.ComposeDecodeHookFunc(replaceList, rejectDecimals)
}

func replaceList(from, to reflect.Value) (any, error) {
	if to.Kind() == reflect.Slice && to.CanSet() {
		to.SetZero()
	}
	return from.Interface(), nil
}

func rejectDecimals(from, to reflect.Value) (any, error) {
	if to.Type() == reflect.TypeFor[int]() && from.CanFloat() && !isWhole(from.Float()) {
		return nil, fmt.Errorf("want a whole number (got %v)", from.Float())
	}
	return from.Interface(), nil
}

func isWhole(f float64) bool {
	const maxExact = 1 << 53
	return math.Trunc(f) == f && math.Abs(f) <= maxExact
}

func decode(value, out any) error {
	c := &mapstructure.DecoderConfig{Result: out}
	DecoderConfig(c)
	dec, err := mapstructure.NewDecoder(c)
	if err != nil {
		return err
	}
	return dec.Decode(value)
}

func unmarshalMapstructure(value any, into json.Unmarshaler) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return into.UnmarshalJSON(data)
}
