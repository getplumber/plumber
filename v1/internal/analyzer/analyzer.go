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
	"github.com/getplumber/plumber/v1/pkg/config"
)

type Input struct {
	Log      zerolog.Logger
	Files    fs.FS
	Provider provider.Provider
}

func (in Input) Offline() bool {
	return in.Provider == nil
}

func (in Input) On(name string) bool {
	return in.Provider != nil && in.Provider.Name() == name
}

type Analyzer interface {
	Name() string
	Block() string
	Paths() []string
	Controls(cfg *config.Config) []policy.Control
	Applies(in Input) bool
	Run(ctx context.Context, in Input, controls []policy.Control) ([]finding.Finding, error)
}

type Document interface {
	Problems() []string
}

func Evaluate(ctx context.Context, in Input, name string, doc Document, offline string, controls []policy.Control) ([]finding.Finding, error) {
	for _, msg := range doc.Problems() {
		in.Log.Warn().Msg(msg)
	}
	if in.Offline() && offline != "" {
		in.Log.Info().Msgf("%s: offline, %s", name, offline)
	}
	return policy.Eval(ctx, policy.Input{Analyzer: name, Document: doc, Controls: controls})
}

func Found(fsys fs.FS, patterns ...string) bool {
	return slices.ContainsFunc(patterns, func(pattern string) bool {
		pattern = strings.TrimPrefix(pattern, "/")
		if dir, ok := strings.CutSuffix(pattern, "/"); ok {
			return Exists(fsys, dir)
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

type step struct {
	analyzer Analyzer
	controls []policy.Control
}

type Plan struct {
	steps []step
}

func NewPlan(all []Analyzer, in Input, cfg *config.Config, only, skip []string) (*Plan, error) {
	if err := checkNames(all, cfg, slices.Concat(only, skip)); err != nil {
		return nil, err
	}
	var steps []step
	var run, off []string
	for _, a := range all {
		if !a.Applies(in) {
			continue
		}
		s := step{analyzer: a}
		for _, c := range a.Controls(cfg) {
			if !selected(only, skip, a.Block(), c.Name) {
				continue
			}
			for _, n := range only {
				if matches(n, a.Block(), c.Name) {
					run = append(run, n)
					if len(c.Checks) == 0 {
						off = append(off, n)
					}
				}
			}
			if len(c.Checks) > 0 {
				s.controls = append(s.controls, c)
			}
		}
		if len(s.controls) > 0 {
			steps = append(steps, s)
		}
	}
	if missing := slices.DeleteFunc(slices.Clone(only), func(n string) bool { return slices.Contains(run, n) }); len(missing) > 0 {
		return nil, fmt.Errorf("controls that no analyzer of this run has: %s", strings.Join(missing, ", "))
	}
	if off = slices.DeleteFunc(off, func(n string) bool { return onSomewhere(steps, n) }); len(off) > 0 {
		return nil, fmt.Errorf("controls turned off in the configuration: %s", strings.Join(off, ", "))
	}
	return &Plan{steps: steps}, nil
}

func onSomewhere(steps []step, name string) bool {
	return slices.ContainsFunc(steps, func(s step) bool {
		return slices.ContainsFunc(s.controls, func(c policy.Control) bool { return matches(name, s.analyzer.Block(), c.Name) })
	})
}

func matches(name, block, control string) bool {
	return name == control || name == block+"."+control
}

func selected(only, skip []string, block, control string) bool {
	in := func(names []string) bool {
		return slices.ContainsFunc(names, func(n string) bool { return matches(n, block, control) })
	}
	return (len(only) == 0 || in(only)) && !in(skip)
}

func checkNames(all []Analyzer, cfg *config.Config, names []string) error {
	var valid []string
	for _, a := range all {
		for _, c := range a.Controls(cfg) {
			valid = append(valid, c.Name, a.Block()+"."+c.Name)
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
		paths = append(paths, s.analyzer.Paths()...)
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
