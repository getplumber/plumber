// Package analyzer defines what an analyzer is, and runs the reads and the checks that one declares.
package analyzer

import (
	"context"
	"fmt"
	"io/fs"

	"github.com/rs/zerolog"

	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
	"github.com/getplumber/plumber/v1/internal/provider"
)

type Input struct {
	Log         zerolog.Logger
	Files       fs.FS
	Provider    provider.Provider
	Environment map[string]string
	Degraded    *Degraded
	FetchFiles  func(ctx context.Context, globs []string) (refused []string, err error)
	Tracked     func(ctx context.Context, paths []string) []string
}

func (in Input) Offline() bool {
	return in.Provider == nil
}

type Analyzer interface {
	Name() string
	Provider() string
	Markers() []string
	Flags() []Flag
	Controls() []check.Control
	PathChecks(offline bool) []string
	Run(ctx context.Context, in Input, controls []check.Control) (Result, error)
}

type Result struct {
	Findings []finding.Finding
	Paths    PathFinder
}

type PathFinder func(ctx context.Context, findings []finding.Finding) ([]finding.Path, error)

type Document interface {
	Problems() []string
}

func Evaluate(ctx context.Context, in Input, doc Document, controls []check.Control) ([]finding.Finding, error) {
	for _, msg := range doc.Problems() {
		in.Log.Warn().Msg(msg)
	}
	out := []finding.Finding{}
	for _, c := range controls {
		for _, ck := range c.Checks {
			input, err := ck.Input(doc)
			if err != nil {
				return nil, fmt.Errorf("%s.%s: %w", c.Name, ck.Name, err)
			}
			found, err := policy.Eval(ctx, ck.Policy, input)
			if err != nil {
				return nil, fmt.Errorf("%s.%s: %w", c.Name, ck.Name, err)
			}
			for i := range found {
				found[i].Control, found[i].Check = c.Name, ck.Name
			}
			out = append(out, found...)
		}
	}
	return out, nil
}
