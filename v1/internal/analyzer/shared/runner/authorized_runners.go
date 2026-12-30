// Package runner turns runner labels and the authorized_runners settings into the input of the runner checks of both providers.
package runner

import (
	"github.com/getplumber/plumber/v1/internal/config"
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

const defaultCapability = "secrets_access"

type RunnerSettings struct {
	AppliesTo         RunnerScope        `json:"applies_to"`
	AuthorizedRunners []AuthorizedRunner `json:"authorized_runners"`
	ForbiddenLabels   []LabelPattern     `json:"forbidden_labels"`
	ForbidHosted      bool               `json:"forbid_github_or_gitlab_hosted_runners"`
	Capabilities      []CapabilityRule   `json:"capabilities"`
}

type RunnerScope struct {
	Capabilities []string `json:"capabilities"`
	AllJobs      bool     `json:"all_jobs"`
}

type AuthorizedRunner struct {
	Labels []LabelPattern `json:"labels"`
	Group  *LabelPattern  `json:"group,omitempty"`
}

func (s LabelSyntax) Settings(cfg setting.AuthorizedRunners, declared []config.Capability) RunnerSettings {
	out := RunnerSettings{
		AppliesTo:         RunnerScope{Capabilities: append([]string{}, cfg.AppliesTo.Capabilities...), AllJobs: cfg.AppliesTo.AllJobs},
		AuthorizedRunners: []AuthorizedRunner{},
		ForbiddenLabels:   s.patterns(cfg.ForbiddenLabels),
		ForbidHosted:      cfg.ForbidGithubOrGitlabHostedRunners,
		Capabilities:      []CapabilityRule{},
	}
	if !cfg.AppliesTo.AllJobs && len(cfg.AppliesTo.Capabilities) == 0 {
		out.AppliesTo.Capabilities = []string{defaultCapability}
	}
	for _, entry := range cfg.AuthorizedRunners {
		runner := AuthorizedRunner{Labels: s.patterns(entry.Labels)}
		if entry.Group != "" {
			runner.Group = new(s.pattern(entry.Group))
		}
		out.AuthorizedRunners = append(out.AuthorizedRunners, runner)
	}
	if !cfg.AppliesTo.AllJobs {
		out.Capabilities = capabilityRules(config.EffectiveCapabilities(declared))
	}
	return out
}
