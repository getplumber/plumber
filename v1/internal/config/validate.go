package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/gobwas/glob"

	"github.com/getplumber/plumber/v1/internal/config/gitlab/project"
	"github.com/getplumber/plumber/v1/internal/config/mise"
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

const (
	Version     = "3.0"
	DefaultFile = ".plumber.yaml"

	versionKey = "version"
)

var errV0 = errors.New(`this is a v0 configuration: run "plumber config migrate" to rewrite it`)

var v0Keys = []string{"controls", "engine", "github.controls", "gitlab.controls"}

func ValidateFile(settings map[string]any, inFile func(key string) bool) error {
	if isV0Version(settings[versionKey]) || HasV0Keys(inFile) {
		return errV0
	}
	if err := validateKeys(settings); err != nil {
		return err
	}
	if err := validateVersion(settings); err != nil {
		return err
	}
	return validateMiseEnabled(settings)
}

func (c *Config) Validate() error {
	if err := validateMiseGlobs(c.Mise); err != nil {
		return err
	}
	if err := c.validateRequired(); err != nil {
		return err
	}
	if err := validateChoices(&c.Gitlab.Project.MergeRequest); err != nil {
		return err
	}
	if err := validateMemberQuota(&c.Gitlab.Project.Members.Quota); err != nil {
		return err
	}
	if err := validateCapabilities(c.Capabilities); err != nil {
		return err
	}
	return c.validateRunners()
}

func HasV0Keys(has func(key string) bool) bool {
	return slices.ContainsFunc(v0Keys, has)
}

func isV0Version(value any) bool {
	switch v := value.(type) {
	case string:
		return v == "" || v == "1.0" || v == "2.0"
	case int:
		return v == 1 || v == 2
	case float64:
		return v == 1 || v == 2
	}
	return false
}

func IsCurrentVersion(version any) (bool, error) {
	if version == nil || isV0Version(version) {
		return false, nil
	}
	err := versionError(version)
	return err == nil, err
}

func validateVersion(settings map[string]any) error {
	value, ok := settings[versionKey]
	if !ok {
		return fmt.Errorf("version is missing (want %q)", Version)
	}
	return versionError(value)
}

func versionError(value any) error {
	s, ok := value.(string)
	switch {
	case !ok:
		return fmt.Errorf("version must be a string: write version: %q, in quotes", Version)
	case s != Version:
		return fmt.Errorf("unsupported version %q (want %q)", s, Version)
	}
	return nil
}

func validateMiseEnabled(settings map[string]any) error {
	section, ok := settings["mise"].(map[string]any)
	if !ok {
		return nil
	}
	if _, ok := section["enabled"]; !ok {
		return errors.New("mise: enabled is missing (want true or false)")
	}
	return nil
}

func validateMiseGlobs(m *mise.Mise) error {
	for _, list := range []struct {
		key        string
		patterns   []string
		separators []rune
	}{
		{key: "mise.exempt_paths", patterns: m.ExemptPaths, separators: []rune{'/'}},
		{key: "mise.exempt_packages", patterns: m.ExemptPackages},
		{key: "mise.lockfile.provenance.required", patterns: m.Lockfile.Provenance.Required},
		{key: "mise.versions.forbidden_versions.versions", patterns: m.Versions.ForbiddenVersions.Versions},
		{key: "mise.sources.tools.trusted", patterns: m.Sources.Tools.Trusted},
		{key: "mise.sources.registries.trusted", patterns: m.Sources.Registries.Trusted},
		{key: "mise.sources.replacements.trusted", patterns: m.Sources.Replacements.Trusted},
		{key: "mise.sources.options.trusted", patterns: m.Sources.Options.Trusted},
		{key: "mise.tasks.required_tasks.required", patterns: m.Tasks.RequiredTasks.Required},
	} {
		for _, pattern := range list.patterns {
			if _, err := glob.Compile(pattern, list.separators...); err != nil {
				return fmt.Errorf("%s: pattern %q isn't a valid glob: %w", list.key, pattern, err)
			}
		}
	}
	return nil
}

func (c *Config) validateRequired() error {
	for _, check := range []struct {
		key      string
		required setting.Required
	}{
		{key: "github.workflow.uses.required_actions", required: c.Github.Workflow.Uses.RequiredActions.Required},
		{key: "gitlab.ci.include.required_components", required: c.Gitlab.CI.Include.RequiredComponents.Required},
		{key: "gitlab.ci.include.required_templates", required: c.Gitlab.CI.Include.RequiredTemplates.Required},
	} {
		if _, err := setting.RequiredGroups(check.required.Required, check.required.RequiredGroups); err != nil {
			return fmt.Errorf("%s: %w", check.key, err)
		}
	}
	return nil
}

func validateChoices(mr *project.MergeRequest) error {
	for _, c := range []struct {
		key     string
		value   *string
		allowed []string
	}{
		{
			key:     "approval_settings.behavior_when_commit_is_added",
			value:   mr.ApprovalSettings.BehaviorWhenCommitIsAdded,
			allowed: []string{"keep_approvals", "remove_approvals_by_code_owners", "remove_all_approvals"},
		},
		{key: "merge_settings.merge_method", value: mr.MergeSettings.MergeMethod, allowed: []string{"merge", "ff", "rebase_merge"}},
		{key: "merge_settings.squash_option", value: mr.MergeSettings.SquashOption, allowed: []string{"never", "always", "default_on", "default_off"}},
	} {
		if c.value != nil && !slices.Contains(c.allowed, *c.value) {
			return fmt.Errorf("gitlab.project.merge_request.%s: unknown value %q (want one of %s)", c.key, *c.value, strings.Join(c.allowed, ", "))
		}
	}
	return nil
}

func validateMemberQuota(q *project.MemberQuota) error {
	const key = "gitlab.project.members.quota"
	for _, b := range []struct {
		role      string
		low, high *int
	}{
		{role: "owner", low: q.OwnerMin, high: q.OwnerMax},
		{role: "maintainer", low: q.MaintainerMin, high: q.MaintainerMax},
		{role: "developer", low: q.DeveloperMin, high: q.DeveloperMax},
		{role: "total", low: q.TotalMin, high: q.TotalMax},
	} {
		switch {
		case b.low != nil && *b.low < 0:
			return fmt.Errorf("%s.%s_min: must be at least 0 (got %d)", key, b.role, *b.low)
		case b.high != nil && *b.high < 0:
			return fmt.Errorf("%s.%s_max: must be at least 0 (got %d)", key, b.role, *b.high)
		case b.low != nil && b.high != nil && *b.low > *b.high:
			return fmt.Errorf("%s: %s_min (%d) exceeds %s_max (%d)", key, b.role, *b.low, b.role, *b.high)
		}
	}
	return nil
}
