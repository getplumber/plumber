package analyzer

import (
	"context"
	"io/fs"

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
