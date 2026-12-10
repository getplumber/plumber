package policy

import (
	"fmt"
	"slices"
	"strings"
)

type Control struct {
	Path   string `json:"path"`
	Config any    `json:"config"`
}

func Add[T any](controls []Control, path string, config *T) []Control {
	if config == nil {
		return append(controls, Control{Path: path})
	}
	return append(controls, Control{Path: path, Config: config})
}

func Select(all []Control, names []string) ([]Control, error) {
	var valid, unknown, off []string
	for _, c := range all {
		valid = append(valid, c.Path)
		if c.Config == nil && slices.Contains(names, c.Path) {
			off = append(off, c.Path)
		}
	}
	for _, n := range names {
		if !slices.Contains(valid, n) && !slices.Contains(unknown, n) {
			unknown = append(unknown, n)
		}
	}
	if len(unknown) > 0 {
		slices.Sort(valid)
		return nil, fmt.Errorf("unknown control names: %s (valid: %s)", strings.Join(unknown, ", "), strings.Join(valid, ", "))
	}
	if len(off) > 0 {
		return nil, fmt.Errorf("controls turned off in the configuration: %s", strings.Join(off, ", "))
	}
	return slices.DeleteFunc(slices.Clone(all), func(c Control) bool {
		return c.Config == nil || len(names) > 0 && !slices.Contains(names, c.Path)
	}), nil
}
