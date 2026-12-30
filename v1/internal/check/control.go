package check

import "slices"

type Control struct {
	Name   string
	Checks []Check
	Off    []Off
}

type Off struct {
	Check string
	Key   string
	Needs []Need
}

func NewControl(name string, config Config, checks ...Check) Control {
	c := Control{Name: name}
	for _, check := range checks {
		switch full := name + "." + check.Name; {
		case !config.IsEnabled():
			c.Off = append(c.Off, Off{Check: full, Key: name, Needs: check.Needs})
		case !check.enabled:
			c.Off = append(c.Off, Off{Check: full, Key: full, Needs: check.Needs})
		default:
			c.Checks = append(c.Checks, check)
		}
	}
	return c
}

func (c Control) OffWithAnalyzer() Control {
	out := Control{Name: c.Name}
	for _, off := range c.Off {
		out.Off = append(out.Off, Off{Check: off.Check, Needs: off.Needs})
	}
	for _, check := range c.Checks {
		out.Off = append(out.Off, Off{Check: c.Name + "." + check.Name, Needs: check.Needs})
	}
	return out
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

func AnyReads(controls []Control, n Need) bool {
	return slices.ContainsFunc(Needs(controls...), func(m Need) bool { return m.Name == n.Name })
}
