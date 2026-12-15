package config

import (
	"errors"
	"fmt"
	"maps"
	"slices"
)

const (
	Version     = "3.0"
	DefaultFile = ".plumber.yaml"
)

var errV0 = errors.New(`this is a v0 configuration: run "plumber config migrate" to rewrite it`)

var v0Keys = []string{"controls", "engine", "github.controls", "gitlab.controls"}

func Check(settings map[string]any, inFile func(key string) bool) error {
	if isV0Version(settings[versionKey]) || slices.ContainsFunc(v0Keys, inFile) {
		return errV0
	}
	if err := checkKeys(settings); err != nil {
		return err
	}
	if err := checkVersion(settings); err != nil {
		return err
	}
	return checkMiseEnabled(settings)
}

func isV0Version(value any) bool {
	switch v := value.(type) {
	case string:
		return v == "" || v == "1.0" || v == "2.0"
	case int:
		return v == 1 || v == 2
	case float64:
		return v == 1 || v == 2
	}
	return false
}

func checkVersion(settings map[string]any) error {
	value, ok := settings[versionKey]
	if !ok {
		return fmt.Errorf("version is missing (want %q)", Version)
	}
	return versionError(value)
}

func versionError(value any) error {
	s, ok := value.(string)
	switch {
	case !ok:
		return fmt.Errorf("version must be a string: write version: %q, in quotes", Version)
	case s != Version:
		return fmt.Errorf("unsupported version %q (want %q)", s, Version)
	}
	return nil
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
