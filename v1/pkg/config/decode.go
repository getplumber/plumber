package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
)

func Decode(settings map[string]any, c *Config) error {
	settings = withoutEmpty(settings)
	data, err := json.Marshal(settings)
	if err != nil {
		return fmt.Errorf("decode the configuration: %w", err)
	}
	if _, ok := settings["capabilities"]; ok {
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
