package registry

import (
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/config"
)

type Rights struct {
	Needed   []Right
	Optional []Right
}

type Right struct {
	check.Right

	Checks []string
}

func RightsOf(control string) Rights {
	for _, a := range Build(everyRead()) {
		for _, c := range a.Controls() {
			if a.Name()+"."+c.Name == control {
				return rightsOf(c)
			}
		}
	}
	return Rights{}
}

func everyRead() *config.Config {
	cfg := config.Default()
	cfg.Gitlab.Project.Members.Quota.TotalMin = new(1)
	return cfg
}

func rightsOf(c check.Control) Rights {
	var r Rights
	checks := c.OffWithAnalyzer().Off
	slices.SortFunc(checks, func(a, b check.Off) int { return strings.Compare(a.Check, b.Check) })
	for _, ck := range checks {
		name := strings.TrimPrefix(ck.Check, c.Name+".")
		var needed []check.Right
		for _, n := range ck.Needs {
			if !n.Optional {
				needed = append(needed, n.Right)
				r.Needed = addRight(r.Needed, n.Right, name)
			}
		}
		for _, n := range ck.Needs {
			if n.Optional && !n.Right.EveryRun && !slices.Contains(needed, n.Right) {
				r.Optional = addRight(r.Optional, n.Right, name)
			}
		}
	}
	return r
}

func addRight(rights []Right, right check.Right, name string) []Right {
	if right == (check.Right{}) {
		return rights
	}
	i := slices.IndexFunc(rights, func(r Right) bool { return r.Right == right })
	if i < 0 {
		return append(rights, Right{Right: right, Checks: []string{name}})
	}
	if !slices.Contains(rights[i].Checks, name) {
		rights[i].Checks = append(rights[i].Checks, name)
	}
	return rights
}
