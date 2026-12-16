package github

import (
	"context"
	"fmt"
	"strings"

	"github.com/rs/zerolog"

	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
	"github.com/getplumber/plumber/v1/internal/provider/snapshot"
	configgithub "github.com/getplumber/plumber/v1/pkg/config/github"
)

type source interface {
	Fetch(ctx context.Context) (*snapshot.Snapshot, error)
}

type Analyzer struct {
	log      zerolog.Logger
	source   source
	controls []policy.Control
}

func NewAnalyzer(log zerolog.Logger, cfg *configgithub.Github, host, path, ref string, only, skip []string) (*Analyzer, error) {
	owner, repo, ok := strings.Cut(path, "/")
	if !ok || owner == "" || repo == "" || strings.Contains(repo, "/") {
		if ok && strings.Contains(owner, ".") {
			return nil, fmt.Errorf("a GitHub target on another host is a URL: write %q", "https://"+path)
		}
		return nil, fmt.Errorf("a GitHub target is owner/repo (got %q on %s)", path, host)
	}
	return newAnalyzer(log, cfg, NewClient(log, host, owner, repo, ref), only, skip)
}

func NewStaticAnalyzer(log zerolog.Logger, cfg *configgithub.Github, root string, only, skip []string) (*Analyzer, error) {
	return newAnalyzer(log, cfg, &disk{root: root}, only, skip)
}

func newAnalyzer(log zerolog.Logger, cfg *configgithub.Github, src source, only, skip []string) (*Analyzer, error) {
	selected, err := policy.Select(Controls(cfg), only, skip)
	if err != nil {
		return nil, err
	}
	return &Analyzer{log: log, source: src, controls: selected}, nil
}

func (a *Analyzer) Run(ctx context.Context) ([]finding.Finding, error) {
	r, err := a.source.Fetch(ctx)
	if err != nil {
		return nil, err
	}
	in, err := Load(r)
	if err != nil {
		return nil, err
	}
	for _, msg := range in.Problems() {
		a.log.Warn().Msg(msg)
	}
	return policy.Eval(ctx, policy.Input{Document: in, Controls: a.controls})
}
