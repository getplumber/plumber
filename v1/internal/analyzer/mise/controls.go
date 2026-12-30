package mise

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/config"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/lockfile"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/sources"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/tasks"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/versions"
	"github.com/getplumber/plumber/v1/internal/check"
	configmise "github.com/getplumber/plumber/v1/internal/config/mise"
)

func controls(s *configmise.Mise) []check.Control {
	exempt := policyinput.ExemptionsOf(s)
	all := []check.Control{
		check.NewControl(
			"config", s.Config,
			config.Required(s.Config.Required, exempt),
			config.LocalFiles(s.Config.LocalFiles, exempt),
		),
		check.NewControl(
			"lockfile", s.Lockfile,
			lockfile.Committed(s.Lockfile.Committed, exempt),
			lockfile.LockedTools(s.Lockfile.LockedTools, exempt),
			lockfile.Checksums(s.Lockfile.Checksums, exempt),
			lockfile.Provenance(s.Lockfile.Provenance, exempt),
			lockfile.Platforms(s.Lockfile.Platforms, exempt),
			lockfile.Format(s.Lockfile.Format, exempt),
		),
		check.NewControl("versions", s.Versions, versions.ForbiddenVersions(s.Versions.ForbiddenVersions, exempt)),
		check.NewControl(
			"sources", s.Sources,
			sources.Tools(s.Sources.Tools, exempt),
			sources.Registries(s.Sources.Registries, s.Sources.Tools, exempt),
			sources.Replacements(s.Sources.Replacements, exempt),
			sources.Options(s.Sources.Options, s.Sources.Tools, exempt),
		),
		check.NewControl("tasks", s.Tasks, tasks.RequiredTasks(s.Tasks.RequiredTasks, exempt)),
	}
	if !s.Enabled {
		for i := range all {
			all[i] = all[i].OffWithAnalyzer()
		}
	}
	return all
}
