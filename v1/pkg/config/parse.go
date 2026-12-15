package config

import (
	"errors"
	"fmt"
	"slices"
)

const (
	Version     = "3.0"
	DefaultFile = ".plumber.yaml"
)

var errV0 = errors.New(`this is a v0 configuration: run "plumber config migrate" to rewrite it`)

var v0Keys = []string{"controls", "engine", "github.controls", "gitlab.controls"}

func Check(settings map[string]any, inFile func(key string) bool) error {
	if isV0Version(settings["version"]) || slices.ContainsFunc(v0Keys, inFile) {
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
