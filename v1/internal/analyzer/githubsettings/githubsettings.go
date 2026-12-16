package githubsettings

import (
	"context"
	"fmt"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
	githubprovider "github.com/getplumber/plumber/v1/internal/provider/github"
	"github.com/getplumber/plumber/v1/pkg/config"
)

type Analyzer struct{}

func (Analyzer) Name() string    { return "github-settings" }
func (Analyzer) Block() string   { return "github" }
func (Analyzer) Paths() []string { return nil }

func (Analyzer) Controls(cfg *config.Config) []policy.Control {
	p := cfg.Github.Protection
	return []policy.Control{
		policy.NewControl("protection", p, policy.Check{Name: "branches", Config: p.Branches}),
	}
}

func (Analyzer) Applies(in analyzer.Input) bool {
	_, ok := in.Provider.(*githubprovider.Client)
	return ok
}

func (Analyzer) Run(ctx context.Context, in analyzer.Input, _ []policy.Control) ([]finding.Finding, error) {
	if !in.Config.Github.Protection.Branches.DefaultMustBeProtected {
		return nil, nil
	}
	client := in.Provider.(*githubprovider.Client)
	branch, protected, err := client.DefaultBranchProtected(ctx)
	if err != nil {
		return nil, fmt.Errorf("github-settings: read the default branch: %w", err)
	}
	if protected {
		return nil, nil
	}
	issue, _ := config.LookupIssue("ISSUE-501")
	return []finding.Finding{{
		Code:     issue.Code,
		Control:  "protection",
		Severity: issue.Severity,
		Message:  fmt.Sprintf("the default branch %s has no protection", branch),
	}}, nil
}
