package analyzer

import (
	"context"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"github.com/rs/zerolog"

	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
	"github.com/getplumber/plumber/v1/internal/provider"
)

type Input struct {
	Log      zerolog.Logger
	Files    fs.FS
	Provider provider.Provider
}

func (in Input) Offline() bool {
	return in.Provider == nil
}

type Flag struct {
	Name        string
	Key         string
	Usage       string
	OfflineOnly string
}

type Analyzer interface {
	Name() string
	Provider() string
	Markers() []string
	Paths() []string
	Flags() []Flag
	Controls() []policy.Control
	Run(ctx context.Context, in Input, controls []policy.Control) ([]finding.Finding, error)
}

type Document interface {
	Problems() []string
}

func Evaluate(ctx context.Context, in Input, name string, doc Document, controls []policy.Control) ([]finding.Finding, error) {
	for _, msg := range doc.Problems() {
		in.Log.Warn().Msg(msg)
	}
	return policy.Eval(ctx, policy.Input{Analyzer: name, Document: doc, Controls: controls})
}

func Found(fsys fs.FS, patterns ...string) bool {
	return slices.ContainsFunc(patterns, func(pattern string) bool {
		pattern = strings.TrimPrefix(pattern, "/")
		if dir, ok := strings.CutSuffix(pattern, "/"); ok {
			return Exists(fsys, dir)
		}
		if Exists(fsys, pattern) {
			return true
		}
		matches, err := fs.Glob(fsys, pattern)
		return err == nil && len(matches) > 0
	})
}

func Exists(fsys fs.FS, names ...string) bool {
	return slices.ContainsFunc(names, func(name string) bool {
		_, err := fs.Stat(fsys, name)
		return err == nil
	})
}

func Applicable(all []Analyzer, in Input) []Analyzer {
	return slices.DeleteFunc(slices.Clone(all), func(a Analyzer) bool { return !applies(a, in) })
}

func applies(a Analyzer, in Input) bool {
	if in.Offline() {
		return Found(in.Files, a.Markers()...)
	}
	return a.Provider() == "" || a.Provider() == in.Provider.Name()
}

func Describe(all []Analyzer) string {
	var parts []string
	for _, a := range all {
		markers := a.Markers()
		if len(markers) == 0 {
			continue
		}
		part := a.Name() + " (" + strings.Trim(markers[0], "/")
		if len(markers) > 1 {
			part += ", ..."
		}
		parts = append(parts, part+")")
	}
	if len(parts) < 2 {
		return strings.Join(parts, "")
	}
	return strings.Join(parts[:len(parts)-1], ", ") + " or " + parts[len(parts)-1]
}

func CheckRemoteFlags(all []Analyzer, changed func(name string) bool) error {
	for _, a := range all {
		for _, f := range a.Flags() {
			if f.OfflineOnly != "" && changed(f.Name) {
				return fmt.Errorf("--%s works with --offline only: %s", f.Name, f.OfflineOnly)
			}
		}
	}
	return nil
}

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
		case c.Settings && in.Offline():
			unread = append(unread, c.Name)
		default:
			s.controls = append(s.controls, c)
		}
	}
	if len(unread) > 0 {
		in.Log.Info().Msgf("%s: offline, the settings aren't read, so these controls don't run: %s", a.Name(), strings.Join(unread, ", "))
	}
	return s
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

func (p *Plan) Paths() []string {
	var paths []string
	for _, s := range p.steps {
		if slices.ContainsFunc(s.controls, func(c policy.Control) bool { return !c.Settings }) {
			paths = append(paths, s.analyzer.Paths()...)
		}
	}
	slices.Sort(paths)
	return slices.Compact(paths)
}

func (p *Plan) Run(ctx context.Context, in Input) ([]finding.Finding, error) {
	out := []finding.Finding{}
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
