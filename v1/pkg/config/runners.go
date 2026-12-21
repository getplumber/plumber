package config

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"mvdan.cc/sh/v3/pattern"
)

const (
	maxCapabilities     = 50
	maxRecognizers      = 32
	maxPatternsPerField = 64
	maxToolBytes        = 64
	maxPatternBytes     = 256
)

var capabilityName = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)

var runnerChecks = []string{
	"github.pipeline.authorized_runners",
	"gitlab.pipeline.authorized_runners",
}

type runnerCheck struct {
	Enabled   bool `json:"enabled"`
	AppliesTo struct {
		Capabilities []string `json:"capabilities"`
		AllJobs      bool     `json:"all_jobs"`
	} `json:"applies_to"`
	AuthorizedRunners []struct {
		Labels []string `json:"labels"`
		Group  string   `json:"group"`
	} `json:"authorized_runners"`
	ForbiddenLabels []string `json:"forbidden_labels"`
	ForbidHosted    bool     `json:"forbid_github_or_gitlab_hosted_runners"`
}

func checkCapabilities(settings map[string]any) error {
	var declared []Capability
	if err := decodeSetting(settings["capabilities"], &declared); err != nil {
		return fmt.Errorf("capabilities: %w", err)
	}
	if len(declared) > maxCapabilities {
		return fmt.Errorf("capabilities: at most %d capabilities", maxCapabilities)
	}
	seen := map[string]bool{}
	for _, c := range declared {
		if err := checkCapability(c); err != nil {
			return fmt.Errorf("capabilities: %q: %w", c.Name, err)
		}
		if seen[c.Name] {
			return fmt.Errorf("capabilities: %q is declared twice", c.Name)
		}
		seen[c.Name] = true
	}
	for _, c := range BuiltinCapabilities() {
		seen[c.Name] = true
	}
	for _, name := range runnerChecks {
		var check runnerCheck
		if err := decodeSetting(lookup(settings, name), &check); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if err := check.validate(strings.HasPrefix(name, "gitlab."), seen); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}

func checkCapability(c Capability) error {
	if !capabilityName.MatchString(c.Name) {
		return errors.New("a capability name is 1 to 64 lowercase letters, digits, underscores or hyphens")
	}
	if len(c.Recognizers) > maxRecognizers {
		return fmt.Errorf("at most %d recognizers", maxRecognizers)
	}
	for i, r := range c.Recognizers {
		if r.Tool != "" && !printable(r.Tool, maxToolBytes) {
			return fmt.Errorf("recognizer %d: tool is 1 to %d bytes with no control character", i, maxToolBytes)
		}
		count := 0
		for field, patterns := range r.fields() {
			if len(patterns) > maxPatternsPerField {
				return fmt.Errorf("recognizer %d: %s: at most %d patterns", i, field, maxPatternsPerField)
			}
			for _, p := range patterns {
				if !printable(p, maxPatternBytes) {
					return fmt.Errorf("recognizer %d: %s: pattern %q is 1 to %d bytes with no control character", i, field, p, maxPatternBytes)
				}
				if err := checkGlob(p); err != nil {
					return fmt.Errorf("recognizer %d: %s: pattern %q isn't a valid glob: %w", i, field, p, err)
				}
			}
			count += len(patterns)
		}
		if count == 0 {
			return fmt.Errorf("recognizer %d has no pattern", i)
		}
	}
	return nil
}

func (r Recognizer) fields() map[string][]string {
	return map[string][]string{
		"images":                   r.Images,
		"commands":                 r.Commands,
		"gitlab_report_types":      r.GitlabReportTypes,
		"gitlab_include_template":  r.GitlabIncludeTemplate,
		"gitlab_include_component": r.GitlabIncludeComponent,
		"gitlab_include_project":   r.GitlabIncludeProject,
		"gitlab_keywords":          r.GitlabKeywords,
		"github_actions":           r.GithubActions,
		"github_permissions":       r.GithubPermissions,
		"github_expressions":       r.GithubExpressions,
	}
}

func printable(s string, maxBytes int) bool {
	return s != "" && len(s) <= maxBytes && !strings.ContainsFunc(s, unicode.IsControl)
}

func (c runnerCheck) validate(gitlab bool, declared map[string]bool) error {
	if c.AppliesTo.AllJobs && len(c.AppliesTo.Capabilities) > 0 {
		return errors.New("applies_to: set capabilities or all_jobs, not both")
	}
	for _, name := range c.AppliesTo.Capabilities {
		if !declared[name] {
			return fmt.Errorf("applies_to: no capability is named %q", name)
		}
	}
	if err := c.validatePatterns(gitlab); err != nil {
		return err
	}
	if c.Enabled && len(c.AuthorizedRunners) == 0 && len(c.ForbiddenLabels) == 0 && !c.ForbidHosted {
		return errors.New("set at least one of authorized_runners, forbidden_labels and forbid_github_or_gitlab_hosted_runners")
	}
	return nil
}

func (c runnerCheck) validatePatterns(gitlab bool) error {
	for i, e := range c.AuthorizedRunners {
		switch {
		case gitlab && e.Group != "":
			return fmt.Errorf("authorized_runners[%d]: group is for GitHub, a GitLab runner has tags only", i)
		case len(e.Labels) == 0 && e.Group == "":
			return fmt.Errorf("authorized_runners[%d]: set labels, group or both", i)
		}
		for _, p := range append(slices.Clone(e.Labels), e.Group) {
			if err := checkGlob(p); err != nil {
				return fmt.Errorf("authorized_runners[%d]: pattern %q isn't a valid glob: %w", i, p, err)
			}
		}
	}
	for _, p := range c.ForbiddenLabels {
		if err := checkGlob(p); err != nil {
			return fmt.Errorf("forbidden_labels: pattern %q isn't a valid glob: %w", p, err)
		}
	}
	return nil
}

func checkGlob(glob string) error {
	expr, err := pattern.Regexp(glob, pattern.EntireString)
	if err != nil {
		return err
	}
	_, err = regexp.Compile(expr)
	return err
}

func lookup(settings map[string]any, name string) any {
	var value any = settings
	for key := range strings.SplitSeq(name, ".") {
		m, ok := value.(map[string]any)
		if !ok {
			return nil
		}
		value = m[key]
	}
	return value
}

func decodeSetting(value, out any) error {
	if value == nil {
		return nil
	}
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return errors.New("the value has the wrong shape")
	}
	return nil
}
