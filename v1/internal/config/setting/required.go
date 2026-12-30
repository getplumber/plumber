// Package setting holds the types that several settings share.
package setting

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

type Required struct {
	Required string `json:"required,omitzero"`

	RequiredGroups [][]string `json:"required_groups,omitzero"`
}

func (r Required) Resolved() [][]string {
	groups, err := RequiredGroups(r.Required, r.RequiredGroups)
	switch {
	case err != nil:
		return [][]string{{r.Required}}
	case groups == nil:
		return [][]string{}
	}
	return groups
}

var errBothRequired = errors.New("required and required_groups are both set: keep one")

func RequiredGroups(required string, groups [][]string) ([][]string, error) {
	switch {
	case strings.TrimSpace(required) == "":
		return groups, nil
	case len(groups) > 0:
		return nil, errBothRequired
	}
	p := &expression{tokens: strings.Fields(strings.NewReplacer("(", " ( ", ")", " ) ").Replace(required))}
	dnf, err := p.or()
	if err == nil && p.pos < len(p.tokens) {
		err = fmt.Errorf("unexpected %q", p.tokens[p.pos])
	}
	if err != nil {
		return nil, fmt.Errorf("required %q: %w", required, err)
	}
	return dnf, nil
}

type expression struct {
	tokens []string
	pos    int
}

func (e *expression) next(word string) bool {
	if e.pos < len(e.tokens) && strings.EqualFold(e.tokens[e.pos], word) {
		e.pos++
		return true
	}
	return false
}

func (e *expression) or() ([][]string, error) {
	var out [][]string
	for {
		and, err := e.and()
		if err != nil {
			return nil, err
		}
		out = append(out, and...)
		if !e.next("OR") {
			return out, nil
		}
	}
}

func (e *expression) and() ([][]string, error) {
	out := [][]string{nil}
	for {
		atom, err := e.atom()
		if err != nil {
			return nil, err
		}
		var product [][]string
		for _, a := range out {
			for _, b := range atom {
				product = append(product, slices.Concat(a, b))
			}
		}
		out = product
		if !e.next("AND") {
			return out, nil
		}
	}
}

func (e *expression) atom() ([][]string, error) {
	if e.pos == len(e.tokens) {
		return nil, errors.New("unexpected end")
	}
	if e.next("(") {
		dnf, err := e.or()
		if err == nil && !e.next(")") {
			err = errors.New("missing )")
		}
		return dnf, err
	}
	token := e.tokens[e.pos]
	if slices.ContainsFunc([]string{")", "AND", "OR"}, func(s string) bool { return strings.EqualFold(s, token) }) {
		return nil, fmt.Errorf("unexpected %q", token)
	}
	e.pos++
	return [][]string{{token}}, nil
}
