package policy

import (
	"fmt"
	"slices"
	"strings"
)

type Check struct {
	Name    string `json:"name"`
	Enabled bool   `json:"-"`
	Config  any    `json:"config"`
}

type Control struct {
	Name   string  `json:"name"`
	Checks []Check `json:"checks"`
}

func NewControl(name string, enabled bool, checks ...Check) Control {
	c := Control{Name: name}
	if !enabled {
		return c
	}
	for _, check := range checks {
		if check.Enabled {
			c.Checks = append(c.Checks, check)
		}
	}
	return c
}

func Select(all []Control, names []string) ([]Control, error) {
	var valid, unknown, off []string
	for _, c := range all {
		valid = append(valid, c.Name)
		if len(c.Checks) == 0 && slices.Contains(names, c.Name) {
			off = append(off, c.Name)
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
		return len(c.Checks) == 0 || len(names) > 0 && !slices.Contains(names, c.Name)
	}), nil
}
