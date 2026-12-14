package config

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

const (
	Version     = "3.0"
	DefaultFile = ".plumber.yaml"
)

var errV0 = errors.New(`this is a v0 configuration: run "plumber config migrate" to rewrite it`)

func New(settings map[string]any) (*Config, error) {
	if isV0(settings) {
		return nil, errV0
	}
	if err := checkKeys(settings, ""); err != nil {
		return nil, err
	}
	if err := checkVersion(settings); err != nil {
		return nil, err
	}
	cfg := Default()
	if err := Decode(settings, cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func checkKeys(value any, path string) error {
	switch v := value.(type) {
	case map[string]any:
		for _, key := range slices.Sorted(maps.Keys(v)) {
			name := key
			if path != "" {
				name = path + "." + key
			}
			if key != strings.ToLower(key) {
				return fmt.Errorf("key %q must be snake_case", name)
			}
			if err := checkKeys(v[key], name); err != nil {
				return err
			}
		}
	case []any:
		for i, item := range v {
			if err := checkKeys(item, fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

func isV0(settings map[string]any) bool {
	for key, value := range settings {
		switch key {
		case "version":
			if isV0Version(value) {
				return true
			}
		case "controls", "engine":
			return true
		case "github", "gitlab":
			if section, ok := value.(map[string]any); ok {
				if _, found := section["controls"]; found {
					return true
				}
			}
		}
	}
	return false
}

func isV0Version(value any) bool {
	switch v := value.(type) {
	case string:
		return v == "1.0" || v == "2.0"
	case int:
		return v == 1 || v == 2
	case float64:
		return v == 1 || v == 2
	}
	return false
}

func checkVersion(settings map[string]any) error {
	value, ok := settings["version"]
	if !ok {
		return fmt.Errorf("version is missing (want %q)", Version)
	}
	s, ok := value.(string)
	switch {
	case !ok:
		return fmt.Errorf("version must be a string: write version: %q, in quotes", Version)
	case s != Version:
		return fmt.Errorf("unsupported version %q (want %q)", s, Version)
	}
	return nil
}
