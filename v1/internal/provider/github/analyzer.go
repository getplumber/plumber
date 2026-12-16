package github

import (
	"context"
	"fmt"
	"strings"

	"github.com/rs/zerolog"

	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
	configgithub "github.com/getplumber/plumber/v1/pkg/config/github"
)

type Analyzer struct {
	log      zerolog.Logger
	client   *Client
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
	selected, err := policy.Select(controls(cfg), only, skip)
	if err != nil {
		return nil, err
	}
	return &Analyzer{log: log, client: NewClient(log, host, owner, repo, ref), controls: selected}, nil
}

func (a *Analyzer) Run(ctx context.Context) ([]finding.Finding, error) {
	r, err := a.client.Fetch(ctx)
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
