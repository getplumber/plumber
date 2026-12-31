// Package check defines checks, what they need, and the controls that group them.
package check

import (
	"fmt"
	"slices"
)

type Config interface {
	IsEnabled() bool
}

type Right struct {
	Name     string
	EveryRun bool
}

type Need struct {
	Name     string
	Right    Right
	Paths    []string
	Offline  bool
	Optional bool
}

func Optional(n Need) Need {
	n.Optional = true
	return n
}

type OfflineNotice struct {
	Text   string
	Unless []string
}

type Check struct {
	Name           string
	Policy         string
	Needs          []Need
	OfflineNotices []OfflineNotice
	enabled        bool
	input          func(doc any) (any, error)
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

func (c Check) WithNeeds(needs ...Need) Check {
	c.Needs = needs
	return c
}

func (c Check) WarnsOffline(msg string, unlessSet ...string) Check {
	c.OfflineNotices = append(slices.Clone(c.OfflineNotices), OfflineNotice{Text: msg, Unless: unlessSet})
	return c
}

func (c Check) Input(doc any) (any, error) {
	return c.input(doc)
}
