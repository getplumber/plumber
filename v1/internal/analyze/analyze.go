package analyze

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/githubactions"
	"github.com/getplumber/plumber/v1/internal/analyzer/githubsettings"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlabci"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
)

func All() []analyzer.Analyzer {
	return []analyzer.Analyzer{
		githubactions.Analyzer{},
		githubsettings.Analyzer{},
		gitlabci.Analyzer{},
		mise.Analyzer{},
	}
}

func Paths() []string {
	var out []string
	for _, a := range All() {
		out = append(out, a.Paths()...)
	}
	return out
}

type Result struct {
	Ran      []string
	Skipped  []string
	Findings []finding.Finding
}

type planned struct {
	analyzer analyzer.Analyzer
	controls []policy.Control
}

func Run(ctx context.Context, in analyzer.Input, only, skip []string) (Result, error) {
	var res Result
	var plan []planned
	var valid []string
	for _, a := range All() {
		if !a.Applies(in) {
			res.Skipped = append(res.Skipped, a.Name())
			continue
		}
		cs := a.Controls(in.Config)
		for _, c := range cs {
			valid = append(valid, a.Block()+"."+c.Name)
		}
		plan = append(plan, planned{analyzer: a, controls: cs})
	}
	if err := checkNames(slices.Concat(only, skip), valid); err != nil {
		return res, err
	}
	for _, p := range plan {
		controls := slices.DeleteFunc(slices.Clone(p.controls), func(c policy.Control) bool {
			return len(c.Checks) == 0 ||
				len(only) > 0 && !matches(only, p.analyzer.Block(), c.Name) ||
				matches(skip, p.analyzer.Block(), c.Name)
		})
		if len(controls) == 0 {
			res.Skipped = append(res.Skipped, p.analyzer.Name()+" (no control on)")
			continue
		}
		fs, err := p.analyzer.Run(ctx, in, controls)
		if err != nil {
			return res, fmt.Errorf("%s: %w", p.analyzer.Name(), err)
		}
		for i := range fs {
			fs[i].Analyzer = p.analyzer.Name()
		}
		res.Ran = append(res.Ran, p.analyzer.Name())
		res.Findings = append(res.Findings, fs...)
	}
	finding.Sort(res.Findings)
	return res, nil
}

func matches(names []string, block, control string) bool {
	return slices.ContainsFunc(names, func(n string) bool {
		return n == control || n == block+"."+control
	})
}

func checkNames(names, valid []string) error {
	var unknown []string
	for _, n := range names {
		ok := slices.ContainsFunc(valid, func(v string) bool {
			_, control, _ := strings.Cut(v, ".")
			return n == v || n == control
		})
		if !ok {
			unknown = append(unknown, n)
		}
	}
	if len(unknown) == 0 {
		return nil
	}
	slices.Sort(valid)
	return fmt.Errorf("unknown control names: %s (valid: %s)", strings.Join(unknown, ", "), strings.Join(slices.Compact(valid), ", "))
}
