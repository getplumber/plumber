package check

import "fmt"

type Config interface {
	IsEnabled() bool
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

type Check struct {
	Name          string
	Policy        string
	Needs         []Need
	OfflineNotice string
	OfflineUnless []string
	enabled       bool
	input         func(doc any) (any, error)
}

func New[D any](name, policy string, config Config, input func(doc D) (any, error)) Check {
	return Check{
		Name:    name,
		Policy:  policy,
		enabled: config.IsEnabled(),
		input: func(doc any) (any, error) {
			d, ok := doc.(D)
			if !ok {
				return nil, fmt.Errorf("%s reads a %T document, not a %T", name, *new(D), doc)
			}
			return input(d)
		},
	}
}

func (c Check) Reads(needs ...Need) Check {
	c.Needs = needs
	return c
}

func (c Check) WarnsOffline(msg string, unlessSet ...string) Check {
	c.OfflineNotice, c.OfflineUnless = msg, unlessSet
	return c
}

func (c Check) Input(doc any) (any, error) {
	return c.input(doc)
}
