package config

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// Decode reads settings into c: a .plumber.yaml decoded to a map, or the
// merged settings of viper (AllSettings). c is the configuration to start
// from, such as Default. A key that settings leaves out keeps its value in
// c, and a list replaces the one in c.
//
// An unknown key is an error, and so is a value of the wrong type. A string
// is never converted, so a value that comes from an environment variable
// needs its type before the call. On an error, c may be partly filled.
func Decode(settings map[string]any, c *Config) error {
	// Through JSON, so that the json tags and the UnmarshalJSON methods of
	// the types apply. Viper's own Unmarshal ignores both.
	data, err := json.Marshal(settings)
	if err != nil {
		return fmt.Errorf("decode the configuration: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(c); err != nil {
		return fmt.Errorf("decode the configuration: %w", err)
	}
	return nil
}
