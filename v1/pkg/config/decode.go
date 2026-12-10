package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
)

// Decode reads settings into c: a .plumber.yaml decoded to a map, or the
// merged settings of viper (AllSettings). c is the configuration to start
// from, such as Default. A key that settings leaves out keeps its value in
// c, and so does an empty one (github: with nothing under it). A list replaces
// the one in c.
//
// An unknown key is an error, and so is a value of the wrong type, or a mise
// section or check that doesn't say enabled. A string is never converted, so a
// value that comes from an environment variable needs its type before the
// call. On an error, c may be partly filled.
func Decode(settings map[string]any, c *Config) error {
	settings = withoutEmpty(settings)
	// Through JSON, so that the json tags and the UnmarshalJSON methods of
	// the types apply. Viper's own Unmarshal ignores both.
	data, err := json.Marshal(settings)
	if err != nil {
		return fmt.Errorf("decode the configuration: %w", err)
	}
	if _, ok := settings["capabilities"]; ok {
		// encoding/json would decode into the old elements and keep their
		// other fields.
		c.Capabilities = nil
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(c); err != nil {
		return fmt.Errorf("decode the configuration: %w", err)
	}
	if err := checkMiseEnabled(settings); err != nil {
		return fmt.Errorf("decode the configuration: %w", err)
	}
	return nil
}

// withoutEmpty returns a copy of settings without its null values and empty
// sections, at any depth. Viper's AllSettings leaves them out too, so a file
// reads the same with or without viper.
func withoutEmpty(settings map[string]any) map[string]any {
	out := make(map[string]any, len(settings))
	for key, value := range settings {
		if section, ok := value.(map[string]any); ok {
			if section = withoutEmpty(section); len(section) > 0 {
				out[key] = section
			}
			continue
		}
		if value != nil {
			out[key] = value
		}
	}
	return out
}

// checkMiseEnabled returns an error when the mise section, or one of its
// checks, is in settings without its enabled key. The old CLI turned such a
// check on, and the default here may have it off, so the file has to say.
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
