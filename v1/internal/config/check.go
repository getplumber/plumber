package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/gobwas/glob"

	"github.com/getplumber/plumber/v1/internal/config/gitlab/project"
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

const (
	Version     = "3.0"
	DefaultFile = ".plumber.yaml"

	versionKey = "version"
)

var errV0 = errors.New(`this is a v0 configuration: run "plumber config migrate" to rewrite it`)

var v0Keys = []string{"controls", "engine", "github.controls", "gitlab.controls"}

func Check(settings map[string]any, inFile func(key string) bool) error {
	if isV0Version(settings[versionKey]) || HasV0Keys(inFile) {
		return errV0
	}
	if err := checkKeys(settings); err != nil {
		return err
	}
	if err := checkVersion(settings); err != nil {
		return err
	}
	if err := checkMiseEnabled(settings); err != nil {
		return err
	}
	if err := checkMiseGlobs(settings); err != nil {
		return err
	}
	if err := checkRequired(settings); err != nil {
		return err
	}
	if err := checkChoices(settings); err != nil {
		return err
	}
	if err := checkMemberQuota(settings); err != nil {
		return err
	}
	return checkCapabilities(settings)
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

func checkVersion(settings map[string]any) error {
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

func checkMiseEnabled(settings map[string]any) error {
	mise, ok := settings["mise"].(map[string]any)
	if !ok {
		return nil
	}
	if _, ok := mise["enabled"]; !ok {
		return errors.New("mise: enabled is missing (want true or false)")
	}
	return nil
}

var miseGlobs = []struct {
	key        string
	separators []rune
}{
	{key: "mise.exempt_paths", separators: []rune{'/'}},
	{key: "mise.exempt_packages"},
	{key: "mise.lockfile.provenance.required"},
	{key: "mise.versions.forbidden_versions.versions"},
	{key: "mise.sources.tools.trusted"},
	{key: "mise.sources.registries.trusted"},
	{key: "mise.sources.replacements.trusted"},
	{key: "mise.sources.options.trusted"},
	{key: "mise.tasks.required_tasks.required"},
}

func checkMiseGlobs(settings map[string]any) error {
	for _, list := range miseGlobs {
		patterns, ok := lookup(settings, list.key).([]any)
		if !ok {
			continue
		}
		for _, p := range patterns {
			pattern, ok := p.(string)
			if !ok {
				continue
			}
			if _, err := glob.Compile(pattern, list.separators...); err != nil {
				return fmt.Errorf("%s: pattern %q isn't a valid glob: %w", list.key, pattern, err)
			}
		}
	}
	return nil
}

var requiredChecks = []string{
	"github.workflow.uses.required_actions",
	"gitlab.ci.include.required_components",
	"gitlab.ci.include.required_templates",
}

func checkRequired(settings map[string]any) error {
	for _, name := range requiredChecks {
		check, ok := lookup(settings, name).(map[string]any)
		if !ok {
			continue
		}
		required, ok := check["required"].(string)
		if !ok {
			continue
		}
		var groups [][]string
		if list, ok := check["required_groups"].([]any); ok {
			groups = make([][]string, len(list))
		}
		if _, err := setting.RequiredGroups(required, groups); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}

var choices = []struct {
	key    string
	values []string
}{
	{key: "gitlab.project.merge_request.approval_settings.behavior_when_commit_is_added", values: []string{"keep_approvals", "remove_approvals_by_code_owners", "remove_all_approvals"}},
	{key: "gitlab.project.merge_request.merge_settings.merge_method", values: []string{"merge", "ff", "rebase_merge"}},
	{key: "gitlab.project.merge_request.merge_settings.squash_option", values: []string{"never", "always", "default_on", "default_off"}},
}

func checkChoices(settings map[string]any) error {
	for _, c := range choices {
		value, ok := lookup(settings, c.key).(string)
		if ok && !slices.Contains(c.values, value) {
			return fmt.Errorf("%s: unknown value %q (want one of %s)", c.key, value, strings.Join(c.values, ", "))
		}
	}
	return nil
}

const memberQuotaKey = "gitlab.project.members.quota"

func checkMemberQuota(settings map[string]any) error {
	var q project.MemberQuota
	if err := decodeSetting(lookup(settings, memberQuotaKey), &q); err != nil {
		return fmt.Errorf("%s: %w", memberQuotaKey, err)
	}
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
			return fmt.Errorf("%s.%s_min: must be at least 0 (got %d)", memberQuotaKey, b.role, *b.low)
		case b.high != nil && *b.high < 0:
			return fmt.Errorf("%s.%s_max: must be at least 0 (got %d)", memberQuotaKey, b.role, *b.high)
		case b.low != nil && b.high != nil && *b.low > *b.high:
			return fmt.Errorf("%s: %s_min (%d) exceeds %s_max (%d)", memberQuotaKey, b.role, *b.low, b.role, *b.high)
		}
	}
	return nil
}
