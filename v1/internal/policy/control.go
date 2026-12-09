package policy

import (
	"fmt"
	"slices"
	"strings"
)

// Control is one control the engine runs. It is the engine's own model, apart
// from the configuration model of pkg/config: each provider maps its section
// of .plumber.yaml to a list of controls, so the file can change without
// reaching the Rego.
type Control struct {
	// Path names the control on the CLI and in reports, and is the package of
	// its policy under policies/<provider>, such as
	// container.image_must_not_use_forbidden_tags.
	Path string `json:"path"`
	// Config is what the policy reads as input.config.
	Config any `json:"config"`
}

// Add returns controls with the control at path appended. A nil config, or
// one whose On method reports false, marks the control as turned off: it
// stays in the list, so --controls knows its name, with a nil Config, and
// Select leaves it out.
func Add[T any](controls []Control, path string, config *T) []Control {
	if t, ok := any(config).(interface{ On() bool }); config == nil || ok && !t.On() {
		return append(controls, Control{Path: path})
	}
	return append(controls, Control{Path: path, Config: config})
}

// Select returns the controls of all that are turned on, all of them when
// names is empty, otherwise the ones whose path is in names, in the order of
// all. An unknown name is an error that lists the valid ones, and so is a
// name of a control turned off.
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
