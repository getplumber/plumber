package policy

type Config interface {
	IsEnabled() bool
}

type Check struct {
	Name   string `json:"name"`
	Config Config `json:"config"`
}

type Need struct {
	Name     string
	Paths    []string
	Offline  bool
	Optional bool
}

func Optional(n Need) Need {
	n.Optional = true
	return n
}

type Control struct {
	Name   string  `json:"name"`
	Checks []Check `json:"checks"`
	Needs  []Need  `json:"-"`
}

func NewControl(name string, config Config, checks ...Check) Control {
	c := Control{Name: name}
	if !config.IsEnabled() {
		return c
	}
	for _, check := range checks {
		if check.Config.IsEnabled() {
			c.Checks = append(c.Checks, check)
		}
	}
	return c
}

func (c Control) Reads(needs ...Need) Control {
	c.Needs = needs
	return c
}
