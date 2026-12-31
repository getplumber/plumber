package config

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/gobwas/glob"
)

type patternList struct {
	key      string
	patterns []string
	validate func(pattern string) error
}

func (c *Config) validatePatterns() error {
	for _, list := range c.patternLists() {
		for _, pattern := range list.patterns {
			if err := list.validate(pattern); err != nil {
				return fmt.Errorf("%s: pattern %q isn't a valid %w", list.key, pattern, err)
			}
		}
	}
	return nil
}

func (c *Config) patternLists() []patternList {
	workflow, repository := c.Github.Workflow, c.Github.Repository
	ci, project := c.Gitlab.CI, c.Gitlab.Project
	m := c.Mise
	return []patternList{
		{key: "github.workflow.container.forbidden_tags.tags", patterns: workflow.Container.ForbiddenTags.Tags, validate: isGlob},
		{key: "github.workflow.container.forbidden_tags.exempt_images", patterns: workflow.Container.ForbiddenTags.ExemptImages, validate: isGlob},
		{key: "github.workflow.run.unverified_scripts.trusted_urls", patterns: workflow.Run.UnverifiedScripts.TrustedURLs, validate: isGlob},
		{key: "github.workflow.jobs.weakened_security_jobs.security_job_patterns", patterns: workflow.Jobs.WeakenedSecurityJobs.SecurityJobPatterns, validate: isGlob},
		{key: "github.workflow.triggers.untrusted_cache_writes.exempt_workflows", patterns: workflow.Triggers.UntrustedCacheWrites.ExemptWorkflows, validate: isGlob},
		{key: "github.workflow.triggers.untrusted_cache_writes.exempt_jobs", patterns: workflow.Triggers.UntrustedCacheWrites.ExemptJobs, validate: isGlob},
		{key: "github.workflow.uses.authorized_sources.trusted_github_actions", patterns: workflow.Uses.AuthorizedSources.TrustedGitHubActions, validate: isLowercasedGlob},
		{key: "github.repository.protection.branches.name_patterns", patterns: repository.Protection.Branches.NamePatterns, validate: isGlob},
		{key: "github.repository.protection.tags.name_patterns", patterns: repository.Protection.Tags.NamePatterns, validate: isGlob},
		{key: "gitlab.ci.image.forbidden_tags.tags", patterns: ci.Image.ForbiddenTags.Tags, validate: isGlob},
		{key: "gitlab.ci.image.forbidden_tags.exempt_images", patterns: ci.Image.ForbiddenTags.ExemptImages, validate: isGlob},
		{key: "gitlab.ci.image.authorized_sources.trusted_urls", patterns: ci.Image.AuthorizedSources.TrustedURLs, validate: isGlob},
		{key: "gitlab.ci.script.unsafe_variable_expansion.dangerous_variables", patterns: ci.Script.UnsafeVariableExpansion.DangerousVariables, validate: isRegexp},
		{key: "gitlab.ci.script.unsafe_variable_expansion.allowed_patterns", patterns: ci.Script.UnsafeVariableExpansion.AllowedPatterns, validate: isRegexp},
		{key: "gitlab.ci.script.unverified_scripts.trusted_urls", patterns: ci.Script.UnverifiedScripts.TrustedURLs, validate: isGlob},
		{key: "gitlab.ci.jobs.weakened_security_jobs.security_job_patterns", patterns: ci.Jobs.WeakenedSecurityJobs.SecurityJobPatterns, validate: isGlob},
		{key: "gitlab.ci.include.forbidden_versions.forbidden_versions", patterns: ci.Include.ForbiddenVersions.ForbiddenVersions, validate: isGlob},
		{key: "gitlab.ci.include.pinned.trusted_sources", patterns: ci.Include.Pinned.TrustedSources, validate: isLowercasedGlob},
		{key: "gitlab.ci.include.authorized_components.trusted_components", patterns: ci.Include.AuthorizedComponents.TrustedComponents, validate: isLowercasedGlob},
		{key: "gitlab.ci.run.authorized_functions.trusted_functions", patterns: ci.Run.AuthorizedFunctions.TrustedFunctions, validate: isLowercasedGlob},
		{key: "gitlab.project.protection.branches.name_patterns", patterns: project.Protection.Branches.NamePatterns, validate: isGlob},
		{key: "gitlab.project.protection.tags.name_patterns", patterns: project.Protection.Tags.NamePatterns, validate: isGlob},
		{key: "mise.exempt_paths", patterns: m.ExemptPaths, validate: isGlob},
		{key: "mise.exempt_packages", patterns: m.ExemptPackages, validate: isGlob},
		{key: "mise.lockfile.provenance.required", patterns: m.Lockfile.Provenance.Required, validate: isGlob},
		{key: "mise.versions.forbidden_versions.versions", patterns: m.Versions.ForbiddenVersions.Versions, validate: isGlob},
		{key: "mise.sources.tools.trusted", patterns: m.Sources.Tools.Trusted, validate: isLowercasedGlob},
		{key: "mise.sources.registries.trusted", patterns: m.Sources.Registries.Trusted, validate: isLowercasedGlob},
		{key: "mise.sources.replacements.trusted", patterns: m.Sources.Replacements.Trusted, validate: isLowercasedGlob},
		{key: "mise.sources.options.trusted", patterns: m.Sources.Options.Trusted, validate: isLowercasedGlob},
		{key: "mise.tasks.required_tasks.required", patterns: m.Tasks.RequiredTasks.Required, validate: isGlob},
	}
}

func isGlob(pattern string) error {
	if _, err := glob.Compile(pattern); err != nil {
		return fmt.Errorf("glob: %w", err)
	}
	return nil
}

func isLowercasedGlob(pattern string) error {
	return isGlob(strings.ToLower(pattern))
}

func isRegexp(pattern string) error {
	if _, err := regexp.Compile(pattern); err != nil {
		return fmt.Errorf("regular expression: %w", err)
	}
	return nil
}
