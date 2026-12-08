package gitlab

import (
	"context"
	"fmt"
	"strings"

	"github.com/rs/zerolog"

	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
	schemagitlab "github.com/getplumber/plumber/v1/internal/schema/gitlab"
)

// Analyzer analyzes one project of a GitLab instance. It is the GitLab
// implementation of the analyze command's Analyzer.
type Analyzer struct {
	log      zerolog.Logger   // gets the nodes left out (warnings)
	client   *Client          // reads the project to analyze
	controls []policy.Control // the controls to run, with their configuration
}

// NewAnalyzer returns the analyzer of the project at path on the instance
// host, where path is at least namespace/project, at branch, which logs to
// log. It runs the controls named by names, paths in the GitLab schema, or
// every control when names is empty: an unknown path is an error.
func NewAnalyzer(log zerolog.Logger, host, path, branch string, names []string) (*Analyzer, error) {
	if !strings.Contains(path, "/") {
		return nil, fmt.Errorf("a GitLab target is <host>/<namespace>/<project> (got %q)", host+"/"+path)
	}
	selected, err := policy.Select(controls(schemagitlab.Default()), names)
	if err != nil {
		return nil, err
	}
	return &Analyzer{log: log, client: NewClient(log, host, path, branch), controls: selected}, nil
}

// Run analyzes the project. It fetches the CI configuration through the client,
// which checks the token, parses them, logging the nodes it left out as
// warnings, and runs the controls of the analyzer in one policy evaluation.
// The findings come back sorted, each with its control's path.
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
	findings, err := policy.Eval(ctx, policy.Input{Document: in, Controls: a.controls})
	if err != nil {
		return nil, err
	}
	return findings, nil
}
