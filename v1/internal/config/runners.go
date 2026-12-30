package config

import (
	"errors"
	"fmt"
	"slices"

	"github.com/getplumber/plumber/v1/internal/config/setting"
	"github.com/getplumber/plumber/v1/internal/glob"
)

func (c *Config) validateRunners() error {
	capabilities := EffectiveCapabilities(c.Capabilities)
	for _, check := range []struct {
		key       string
		runners   setting.AuthorizedRunners
		hasGroups bool
	}{
		{key: "github.workflow.runners.authorized_runners", runners: c.Github.Workflow.Runners.AuthorizedRunners, hasGroups: true},
		{key: "gitlab.ci.runners.authorized_runners", runners: c.Gitlab.CI.Runners.AuthorizedRunners},
	} {
		if err := validateAuthorizedRunners(check.runners, check.hasGroups, capabilities); err != nil {
			return fmt.Errorf("%s: %w", check.key, err)
		}
	}
	return nil
}

func validateAuthorizedRunners(r setting.AuthorizedRunners, hasGroups bool, capabilities []Capability) error {
	if r.AppliesTo.AllJobs && len(r.AppliesTo.Capabilities) > 0 {
		return errors.New("applies_to: set capabilities or all_jobs, not both")
	}
	for _, name := range r.AppliesTo.Capabilities {
		if !slices.ContainsFunc(capabilities, func(c Capability) bool { return c.Name == name }) {
			return fmt.Errorf("applies_to: no capability is named %q", name)
		}
	}
	if err := validateRunnerPatterns(r, hasGroups); err != nil {
		return err
	}
	if r.Enabled && len(r.AuthorizedRunners) == 0 && len(r.ForbiddenLabels) == 0 && !r.ForbidGithubOrGitlabHostedRunners {
		return errors.New("set at least one of authorized_runners, forbidden_labels and forbid_github_or_gitlab_hosted_runners")
	}
	return nil
}

func validateRunnerPatterns(r setting.AuthorizedRunners, hasGroups bool) error {
	for i, e := range r.AuthorizedRunners {
		switch {
		case !hasGroups && e.Group != "":
			return fmt.Errorf("authorized_runners[%d]: group is for GitHub, a GitLab runner has tags only", i)
		case len(e.Labels) == 0 && e.Group == "":
			return fmt.Errorf("authorized_runners[%d]: set labels, group or both", i)
		}
		for _, p := range append(slices.Clone(e.Labels), e.Group) {
			if err := validateGlob(p); err != nil {
				return fmt.Errorf("authorized_runners[%d]: pattern %q isn't a valid glob: %w", i, p, err)
			}
		}
	}
	for _, p := range r.ForbiddenLabels {
		if err := validateGlob(p); err != nil {
			return fmt.Errorf("forbidden_labels: pattern %q isn't a valid glob: %w", p, err)
		}
	}
	return nil
}

func validateGlob(pattern string) error {
	_, err := glob.Regexp(pattern)
	return err
}
