package config

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

const Version = "3.0"

var errV0 = errors.New(`this is a v0 configuration: run "plumber config migrate" to rewrite it`)

func Read(path string) (map[string]any, error) {
	data, err := os.ReadFile(path) //nolint:gosec // the user names the file to read, as with -c
	if err != nil {
		return nil, fmt.Errorf("read the configuration: %w", err)
	}
	settings, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return settings, nil
}

func Parse(data []byte) (map[string]any, error) {
	var settings map[string]any
	if err := yaml.Unmarshal(data, &settings); err != nil {
		return nil, fmt.Errorf("parse the configuration: %w", err)
	}
	if isV0(settings) {
		return nil, errV0
	}
	if err := checkVersion(settings); err != nil {
		return nil, err
	}
	return settings, nil
}

func isV0(settings map[string]any) bool {
	for key, value := range settings {
		switch strings.ToLower(key) {
		case "version":
			if isV0Version(value) {
				return true
			}
		case "controls", "engine":
			return true
		case "github", "gitlab":
			if section, ok := value.(map[string]any); ok && hasKeyFold(section, "controls") {
				return true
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

func hasKeyFold(m map[string]any, key string) bool {
	for k := range m {
		if strings.EqualFold(k, key) {
			return true
		}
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
