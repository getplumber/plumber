package gitlab

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/rs/zerolog"

	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

type Analyzer struct {
	log      zerolog.Logger
	client   *Client
	controls []policy.Control
}

func NewAnalyzer(log zerolog.Logger, cfg *configgitlab.Gitlab, host, path, ref string, only, skip []string) (*Analyzer, error) {
	if !strings.Contains(path, "/") || slices.Contains(strings.Split(path, "/"), "-") {
		return nil, fmt.Errorf("a GitLab target is group/project, with any subgroups (got %q on %s)", path, host)
	}
	selected, err := policy.Select(controls(cfg), only, skip)
	if err != nil {
		return nil, err
	}
	return &Analyzer{log: log, client: NewClient(log, host, path, ref), controls: selected}, nil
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
