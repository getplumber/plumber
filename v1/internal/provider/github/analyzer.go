package github

import (
	"context"
	"fmt"
	"strings"

	"github.com/rs/zerolog"

	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
	schemagithub "github.com/getplumber/plumber/v1/internal/schema/github"
)

// Analyzer analyzes one repository of github.com. It is the GitHub
// implementation of the analyze command's Analyzer.
type Analyzer struct {
	log      zerolog.Logger   // gets the nodes left out (warnings)
	client   *Client          // reads the repository to analyze
	controls []policy.Control // the controls to run, with their configuration
}

// NewAnalyzer returns the analyzer of github.com/<path>, where path is
// owner/repo, at branch, which logs to log. It runs the controls named by
// names, paths in the GitHub schema, or every control when names is empty: an
// unknown path is an error.
func NewAnalyzer(log zerolog.Logger, path, branch string, names []string) (*Analyzer, error) {
	owner, repo, ok := strings.Cut(path, "/")
	if !ok || owner == "" || repo == "" || strings.Contains(repo, "/") {
		return nil, fmt.Errorf("a GitHub target is github.com/owner/repo (got %q)", "github.com/"+path)
	}
	selected, err := policy.Select(controls(schemagithub.Default()), names)
	if err != nil {
		return nil, err
	}
	return &Analyzer{log: log, client: NewClient(log, owner, repo, branch), controls: selected}, nil
}

// Run analyzes the repository. It fetches the workflows through the client,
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
