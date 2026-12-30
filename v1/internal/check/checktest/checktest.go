// Package checktest describes controls as text, so that tests can compare them.
package checktest

import (
	"fmt"
	"strings"

	"github.com/getplumber/plumber/v1/internal/check"
)

func Names(controls []check.Control) []string {
	var names []string
	for _, c := range controls {
		for _, ck := range c.Checks {
			names = append(names, c.Name+"."+ck.Name)
		}
	}
	return names
}

func Describe(controls []check.Control) []string {
	var lines []string
	for _, c := range controls {
		for _, ck := range c.Checks {
			var needs []string
			for _, n := range ck.Needs {
				needs = append(needs, n.Name)
			}
			lines = append(lines, fmt.Sprintf("%s.%s: %s, reads %s", c.Name, ck.Name, ck.Policy, strings.Join(needs, ", ")))
		}
	}
	return lines
}
