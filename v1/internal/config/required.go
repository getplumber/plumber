package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/config/setting"
)

func (c *Config) validateRequired() error {
	actions, include := c.Github.Workflow.Uses.RequiredActions, c.Gitlab.CI.Include
	for _, check := range []struct {
		key      string
		enabled  bool
		required setting.Required
		validate func(name string) error
	}{
		{key: "github.workflow.uses.required_actions", enabled: actions.Enabled, required: actions.Required, validate: hasNoVersion},
		{key: "gitlab.ci.include.required_components", enabled: include.RequiredComponents.Enabled, required: include.RequiredComponents.Required},
		{key: "gitlab.ci.include.required_templates", enabled: include.RequiredTemplates.Enabled, required: include.RequiredTemplates.Required},
	} {
		if err := validateRequiredNames(check.required, check.enabled, check.validate); err != nil {
			return fmt.Errorf("%s: %w", check.key, err)
		}
	}
	if tasks := c.Mise.Tasks.RequiredTasks; tasks.Enabled && len(tasks.Required) == 0 {
		return errors.New("mise.tasks.required_tasks: the check is on and requires nothing: set required")
	}
	return nil
}

func validateRequiredNames(required setting.Required, enabled bool, validate func(name string) error) error {
	groups, err := setting.RequiredGroups(required.Required, required.RequiredGroups)
	switch {
	case err != nil:
		return err
	case enabled && len(groups) == 0:
		return errors.New("the check is on and requires nothing: set required or required_groups")
	}
	if i := slices.IndexFunc(groups, func(group []string) bool { return len(group) == 0 }); i >= 0 {
		return fmt.Errorf("required_groups[%d] is empty", i)
	}
	if validate == nil {
		return nil
	}
	for _, name := range slices.Concat(groups...) {
		if err := validate(name); err != nil {
			return err
		}
	}
	return nil
}

func hasNoVersion(action string) error {
	if name, _, found := strings.Cut(action, "@"); found {
		return fmt.Errorf("%q has a version, and any version counts: write %q", action, name)
	}
	return nil
}
