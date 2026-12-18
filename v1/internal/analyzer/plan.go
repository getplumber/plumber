package analyzer

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
)

type step struct {
	analyzer Analyzer
	controls []policy.Control
}

type Plan struct {
	steps []step
}

func NewPlan(all []Analyzer, in Input, only, skip []string) (*Plan, error) {
	candidates := make([]step, 0, len(all))
	for _, a := range all {
		candidates = append(candidates, step{analyzer: a, controls: a.Controls()})
	}
	if err := checkNames(candidates, slices.Concat(only, skip)); err != nil {
		return nil, err
	}
	var applicable, steps []step
	for _, candidate := range candidates {
		if !applies(candidate.analyzer, in) {
			continue
		}
		applicable = append(applicable, candidate)
		if s := choose(candidate, in, only, skip); len(s.controls) > 0 {
			steps = append(steps, s)
		}
	}
	if missing := slices.DeleteFunc(slices.Clone(only), func(n string) bool { return named(applicable, skip, n, anyControl) }); len(missing) > 0 {
		return nil, fmt.Errorf("controls that no analyzer of this run has: %s", strings.Join(missing, ", "))
	}
	off := slices.DeleteFunc(slices.Clone(only), func(n string) bool {
		return !named(applicable, skip, n, turnedOff) || named(steps, nil, n, anyControl)
	})
	if len(off) > 0 {
		return nil, fmt.Errorf("controls turned off in the configuration: %s", strings.Join(off, ", "))
	}
	return &Plan{steps: steps}, nil
}

func choose(candidate step, in Input, only, skip []string) step {
	a := candidate.analyzer
	s := step{analyzer: a}
	var unread []string
	for _, c := range candidate.controls {
		switch {
		case turnedOff(c) || !selected(only, skip, a.Name(), c.Name):
		case in.Offline() && slices.ContainsFunc(c.Needs, onlineOnly):
			unread = append(unread, c.Name)
		case in.Offline():
			c.Needs = slices.DeleteFunc(slices.Clone(c.Needs), func(n policy.Need) bool { return !n.Offline })
			s.controls = append(s.controls, c)
		default:
			s.controls = append(s.controls, c)
		}
	}
	if len(unread) > 0 {
		in.Log.Info().Msgf("%s: offline, the provider isn't read, so these controls don't run: %s", a.Name(), strings.Join(unread, ", "))
	}
	return s
}

func onlineOnly(n policy.Need) bool {
	return !n.Optional && !n.Offline
}

func anyControl(policy.Control) bool { return true }

func turnedOff(c policy.Control) bool { return len(c.Checks) == 0 }

func named(steps []step, skip []string, name string, keep func(policy.Control) bool) bool {
	return slices.ContainsFunc(steps, func(s step) bool {
		return slices.ContainsFunc(s.controls, func(c policy.Control) bool {
			return matches(name, s.analyzer.Name(), c.Name) && selected(nil, skip, s.analyzer.Name(), c.Name) && keep(c)
		})
	})
}

func matches(name, analyzer, control string) bool {
	return name == control || name == qualified(analyzer, control)
}

func qualified(analyzer, control string) string {
	return analyzer + "." + control
}

func selected(only, skip []string, analyzer, control string) bool {
	in := func(names []string) bool {
		return slices.ContainsFunc(names, func(n string) bool { return matches(n, analyzer, control) })
	}
	return (len(only) == 0 || in(only)) && !in(skip)
}

func checkNames(candidates []step, names []string) error {
	var valid []string
	for _, s := range candidates {
		for _, c := range s.controls {
			valid = append(valid, c.Name, qualified(s.analyzer.Name(), c.Name))
		}
	}
	var unknown []string
	for _, n := range names {
		if !slices.Contains(valid, n) && !slices.Contains(unknown, n) {
			unknown = append(unknown, n)
		}
	}
	if len(unknown) == 0 {
		return nil
	}
	slices.Sort(valid)
	return fmt.Errorf("unknown control names: %s (valid: %s)", strings.Join(unknown, ", "), strings.Join(slices.Compact(valid), ", "))
}

func (p *Plan) Empty() bool {
	return len(p.steps) == 0
}

func (p *Plan) Analyzers() []string {
	var names []string
	for _, s := range p.steps {
		names = append(names, s.analyzer.Name())
	}
	return names
}

func (p *Plan) paths() []string {
	var paths []string
	for _, s := range p.steps {
		for _, c := range s.controls {
			for _, n := range c.Needs {
				paths = append(paths, n.Paths...)
			}
		}
	}
	slices.Sort(paths)
	return slices.Compact(paths)
}

func (p *Plan) Run(ctx context.Context, in Input) ([]finding.Finding, error) {
	out := []finding.Finding{}
	if p.Empty() {
		return out, nil
	}
	if !in.Offline() {
		files, err := in.Provider.Files(ctx, p.paths())
		if err != nil {
			return nil, err
		}
		in.Files = files
	}
	for _, s := range p.steps {
		found, err := s.analyzer.Run(ctx, in, s.controls)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.analyzer.Name(), err)
		}
		for i := range found {
			found[i].Analyzer = s.analyzer.Name()
		}
		out = append(out, found...)
	}
	finding.Sort(out)
	return out, nil
}
