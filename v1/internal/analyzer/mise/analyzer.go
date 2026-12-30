// Package mise is the mise analyzer: it reads the mise-en-place files of a repository, on any forge.
package mise

import (
	"context"
	"fmt"
	"slices"

	"github.com/gobwas/glob"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/catalog"
	"github.com/getplumber/plumber/v1/internal/check"
	configmise "github.com/getplumber/plumber/v1/internal/config/mise"
)

type Analyzer struct {
	settings *configmise.Mise
}

func New(settings *configmise.Mise) Analyzer {
	return Analyzer{settings: settings}
}

func (Analyzer) Name() string {
	return catalog.AnalyzerMise
}

func (Analyzer) Provider() string {
	return ""
}

func (Analyzer) Markers() []string {
	return nil
}

func (Analyzer) Flags() []analyzer.Flag {
	return nil
}

func (a Analyzer) Controls() []check.Control {
	return controls(a.settings)
}

func (Analyzer) PathChecks(bool) []string {
	return []string{"lockfile.committed", "lockfile.locked_tools", "lockfile.checksums"}
}

func (a Analyzer) Run(ctx context.Context, in analyzer.Input, controls []check.Control) (analyzer.Result, error) {
	doc, err := Load(ctx, in, controls)
	if err != nil {
		return analyzer.Result{}, err
	}
	err = a.reportUnread(in.Degraded, doc.Unread)
	if err != nil {
		return analyzer.Result{}, err
	}
	findings, err := analyzer.Evaluate(ctx, in, doc, controls)
	return analyzer.Result{Findings: findings}, err
}

func (a Analyzer) reportUnread(degraded *analyzer.Degraded, unread []document.UnreadFile) error {
	exempt := make([]*glob.Pattern, 0, len(a.settings.ExemptPaths))
	for _, pattern := range a.settings.ExemptPaths {
		g, err := glob.Compile(pattern, '/')
		if err != nil {
			return fmt.Errorf("exempt_paths: invalid glob %q: %w", pattern, err)
		}
		exempt = append(exempt, g)
	}
	isExempt := func(p string) bool {
		return slices.ContainsFunc(exempt, func(g *glob.Pattern) bool { return g.Match(p) })
	}
	for _, f := range unread {
		used := slices.ContainsFunc(f.UsedBy, func(p string) bool { return !isExempt(p) })
		if used || !isExempt(f.Path) {
			degraded.NotRead(f.Path, analyzer.Reason(f.Err))
		}
	}
	return nil
}
