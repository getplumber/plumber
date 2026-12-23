package check

import "slices"

type Control struct {
	Name   string
	Checks []Check
}

func NewControl(name string, config Config, checks ...Check) Control {
	c := Control{Name: name}
	if !config.IsEnabled() {
		return c
	}
	for _, check := range checks {
		if check.enabled {
			c.Checks = append(c.Checks, check)
		}
	}
	return c
}

func Needs(controls ...Control) []Need {
	var needs []Need
	for _, c := range controls {
		for _, check := range c.Checks {
			for _, n := range check.Needs {
				if !slices.ContainsFunc(needs, func(m Need) bool { return m.Name == n.Name }) {
					needs = append(needs, n)
				}
			}
		}
	}
	return needs
}

func Reads(controls []Control, n Need) bool {
	return slices.ContainsFunc(Needs(controls...), func(m Need) bool { return m.Name == n.Name })
}
