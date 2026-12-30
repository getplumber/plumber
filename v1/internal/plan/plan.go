// Package plan picks the analyzers and controls of a run, runs them and merges their findings.
package plan

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/rs/zerolog"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/provider"
	"github.com/getplumber/plumber/v1/internal/report"
	"github.com/getplumber/plumber/v1/internal/score"
	"github.com/getplumber/plumber/v1/internal/workspace"
)

type step struct {
	analyzer analyzer.Analyzer
	controls []check.Control
}

type Plan struct {
	input          analyzer.Input
	workspace      workspace.Workspace
	steps          []step
	unchecked      []string
	uncheckedTools []string
}

type Options struct {
	Log         zerolog.Logger
	Analyzers   []analyzer.Analyzer
	Workspace   workspace.Workspace
	Provider    provider.Provider
	Environment map[string]string
	Only        []string
	Skip        []string
}

func New(ctx context.Context, o Options) (*Plan, error) {
	p := &Plan{input: analyzer.Input{Log: o.Log, Provider: o.Provider, Environment: o.Environment, FetchFiles: o.Workspace.Fetch, Tracked: o.Workspace.Tracked}, workspace: o.Workspace}
	if err := p.build(ctx, o); err != nil {
		return nil, errors.Join(err, p.Close())
	}
	return p, nil
}

func (p *Plan) build(ctx context.Context, o Options) error {
	in := &p.input
	if in.Offline() {
		files, err := p.workspace.Files(ctx, nil)
		if err != nil {
			return err
		}
		in.Files = files
	}
	all := make([]step, 0, len(o.Analyzers))
	for _, a := range o.Analyzers {
		all = append(all, step{analyzer: a, controls: a.Controls()})
	}
	if err := checkNames(all, slices.Concat(o.Only, o.Skip)); err != nil {
		return err
	}
	anyFiles, found := false, statuses{}
	for _, s := range all {
		if !onProvider(s.analyzer, *in) {
			continue
		}
		hasFiles := hasFilesToCheck(s, *in)
		anyFiles = anyFiles || hasFiles
		p.addUnchecked(s, hasFiles, o)
		if s = choose(s, *in, hasFiles, o, found); len(s.controls) > 0 {
			p.steps = append(p.steps, s)
		}
	}
	if off := found.filter(o.Only, func(got []status) bool { return slices.Contains(got, turnedOff) && !slices.Contains(got, runs) }); len(off) > 0 {
		return fmt.Errorf("controls turned off in the configuration: %s", strings.Join(off, ", "))
	}
	if !anyFiles && in.Offline() {
		return fmt.Errorf("nothing to analyze in %s: no file of %s", p.workspace, describe(o.Analyzers))
	}
	if missing := found.filter(o.Only, func(got []status) bool { return len(got) == 0 }); len(missing) > 0 {
		return fmt.Errorf("controls that no analyzer of this run has: %s", strings.Join(missing, ", "))
	}
	return nil
}

func (p *Plan) addUnchecked(s step, hasFiles bool, o Options) {
	disabled := disabledPathChecks(s, p.input.Offline(), o.Only, o.Skip)
	switch {
	case s.analyzer.Provider() == "":
		p.uncheckedTools = append(p.uncheckedTools, disabled...)
	case hasFiles:
		p.unchecked = append(p.unchecked, disabled...)
	}
}

func choose(candidate step, in analyzer.Input, hasFiles bool, o Options, found statuses) step {
	a := candidate.analyzer
	s := step{analyzer: a}
	var unread []string
	for _, c := range candidate.controls {
		if !selected(o.Only, o.Skip, a.Name(), c.Name) {
			continue
		}
		full := qualified(a.Name(), c.Name)
		if isOff(c) {
			found[full] = turnedOff
			continue
		}
		if !hasFiles {
			continue
		}
		if in.Offline() {
			var dropped []string
			c, dropped = offline(c)
			unread = append(unread, dropped...)
		}
		if len(c.Checks) == 0 {
			found[full] = needsProvider
			continue
		}
		found[full] = runs
		s.controls = append(s.controls, c)
	}
	if len(unread) > 0 {
		in.Log.Info().Msgf("%s: offline, the provider isn't read, so these checks don't run: %s", a.Name(), strings.Join(unread, ", "))
	}
	if in.Offline() && hasFiles {
		warnOffline(in, a.Name(), s.controls)
	}
	return s
}

func offline(c check.Control) (kept check.Control, dropped []string) {
	var checks []check.Check
	for _, ck := range c.Checks {
		if slices.ContainsFunc(ck.Needs, onlineOnly) {
			dropped = append(dropped, c.Name+"."+ck.Name)
			continue
		}
		checks = append(checks, ck)
	}
	c.Checks = checks
	return c, dropped
}

func onlineOnly(n check.Need) bool {
	return !n.Optional && !n.Offline
}

func isOff(c check.Control) bool { return len(c.Checks) == 0 }

func matches(name, full string) bool {
	return name == full || name == groupOf(full)
}

func qualified(owner, control string) string {
	return owner + "." + control
}

func groupOf(full string) string {
	return full[:strings.LastIndex(full, ".")]
}

func selected(only, skip []string, owner, control string) bool {
	in := func(names []string) bool {
		return slices.ContainsFunc(names, func(n string) bool { return matches(n, qualified(owner, control)) })
	}
	return (len(only) == 0 || in(only)) && !in(skip)
}

func checkNames(candidates []step, names []string) error {
	var valid []string
	for _, s := range candidates {
		for _, c := range s.controls {
			full := qualified(s.analyzer.Name(), c.Name)
			valid = append(valid, full, groupOf(full))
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
		for _, n := range check.Needs(s.controls...) {
			paths = append(paths, n.Paths...)
		}
	}
	slices.Sort(paths)
	return slices.Compact(paths)
}

func (p *Plan) Run(ctx context.Context) (report.Report, error) {
	r := report.Report{Findings: []finding.Finding{}}
	if p.Empty() {
		return r, nil
	}
	in := p.input
	in.Degraded = &analyzer.Degraded{}
	files, err := p.workspace.Files(ctx, p.paths())
	if err != nil {
		return report.Report{}, err
	}
	in.Files = files
	finders := map[string]analyzer.PathFinder{}
	for _, s := range p.steps {
		found, err := s.analyzer.Run(ctx, in, s.controls)
		if err != nil {
			return report.Report{}, fmt.Errorf("%s: %w", s.analyzer.Name(), err)
		}
		for i := range found.Findings {
			found.Findings[i].Analyzer = s.analyzer.Name()
		}
		r.Findings = append(r.Findings, found.Findings...)
		finders[s.analyzer.Name()] = found.Paths
	}
	for _, name := range slices.Sorted(maps.Keys(finders)) {
		if finders[name] == nil {
			continue
		}
		paths, err := finders[name](ctx, r.Findings)
		if err != nil {
			return report.Report{}, fmt.Errorf("%s: %w", name, err)
		}
		for i := range paths {
			paths[i].Analyzer = name
		}
		r.Paths = append(r.Paths, paths...)
	}
	finding.Sort(r.Findings)
	finding.SortPaths(r.Paths)
	score.SetSeverities(r.Findings, r.Paths)
	r.Lines = linesOf(files, r.Findings, r.Paths)
	r.Degraded = in.Degraded.List()
	unchecked, askErr := p.uncheckedIn(ctx, finders)
	if askErr != nil {
		return report.Report{}, askErr
	}
	r.Unchecked = unchecked
	if p.ranAny(r.Degraded) {
		r.Score = new(score.Of(r.Findings, r.Paths))
	}
	return r, nil
}

func (p *Plan) ranAny(degraded []report.Degradation) bool {
	left := 0
	for _, s := range p.steps {
		for _, c := range s.controls {
			left += len(c.Checks)
		}
	}
	for _, d := range degraded {
		if d.NotRun {
			left--
		}
	}
	return left > 0
}

func (p *Plan) Close() error {
	var errs []error
	if p.input.Provider != nil {
		errs = append(errs, p.input.Provider.Close())
	}
	return errors.Join(append(errs, p.workspace.Close())...)
}
