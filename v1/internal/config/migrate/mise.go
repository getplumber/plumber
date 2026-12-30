package migrate

import (
	"maps"
	"slices"

	"github.com/getplumber/plumber/v1/internal/jsonkey"
)

const miseKey = "mise"

var misePaths = map[string]string{
	"enabled":         "enabled",
	"required":        "config.required.enabled",
	"exempt_packages": "exempt_packages",
	"exempt_paths":    "exempt_paths",

	"lockfile.enabled":                  "lockfile.enabled",
	"lockfile.require_checksums":        "lockfile.checksums.enabled",
	"lockfile.require_provenance":       "lockfile.provenance.required",
	"lockfile.trusted_provenance":       "lockfile.provenance.trusted",
	"lockfile.required_platforms":       "lockfile.platforms.required",
	"lockfile.minimum_lockfile_version": "lockfile.format.minimum_version",

	"versions.enabled":            "versions.enabled",
	"versions.forbidden_versions": "versions.forbidden_versions.versions",

	"sources.enabled":             "sources.enabled",
	"sources.trusted_tools":       "sources.tools.trusted",
	"sources.trusted_registries":  "sources.registries.trusted",
	"sources.trusted_replacement": "sources.replacements.trusted",
	"sources.trusted_options":     "sources.options.trusted",

	"tasks.enabled":  "tasks.enabled",
	"tasks.required": "tasks.required_tasks.required",
}

var miseSections = []string{"lockfile", "versions", "sources", "tasks"}

func isV0Mise(mise map[string]any) bool {
	if _, ok := mise["config"]; ok {
		return false
	}
	return !slices.ContainsFunc(miseSections, func(name string) bool {
		section, ok := mise[name].(map[string]any)
		return ok && slices.ContainsFunc(slices.Collect(maps.Values(section)), func(v any) bool {
			_, nested := v.(map[string]any)
			return nested
		})
	})
}

func (m *migration) mise(v0, out map[string]any) (rest map[string]any, err error) {
	block, ok := v0[miseKey].(map[string]any)
	if !ok || !isV0Mise(block) {
		return v0, nil
	}
	m.v0Mise = true
	rest = maps.Clone(v0)
	delete(rest, miseKey)
	return rest, m.miseBlock(block, out)
}

func (m *migration) miseBlock(v0, out map[string]any) error {
	mise, err := m.section(out, miseKey, miseKey, miseKey)
	if err != nil {
		return err
	}
	for _, key := range slices.Sorted(maps.Keys(v0)) {
		name, from := v1Key(key), jsonkey.Join(miseKey, key)
		section, ok := v0[key].(map[string]any)
		if !ok || !slices.Contains(miseSections, name) {
			if err := m.miseSetting(mise, name, v0[key], from); err != nil {
				return err
			}
			continue
		}
		if _, err := m.section(mise, name, from, jsonkey.Join(miseKey, name)); err != nil {
			return err
		}
		for _, setting := range slices.Sorted(maps.Keys(section)) {
			if err := m.miseSetting(mise, jsonkey.Join(name, v1Key(setting)), section[setting], jsonkey.Join(from, setting)); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *migration) miseSetting(mise map[string]any, name string, value any, from string) error {
	path, ok := misePaths[name]
	switch {
	case ok && value != nil:
		return m.place(mise, miseKey, path, value, from)
	case !ok && (value != nil || !slices.Contains(miseSections, name)):
		m.unknown = append(m.unknown, from)
	}
	return nil
}

func keepMiseMeaning(out map[string]any, legacy bool) {
	mise := sectionAt(out, []string{miseKey}, true)
	setDefault(mise, enabledKey, legacy)
	for _, name := range miseSections {
		written := sectionAt(mise, []string{name}, false) != nil
		if !written && !legacy {
			continue
		}
		section := sectionAt(mise, []string{name}, true)
		setDefault(section, enabledKey, written)
		on := section[enabledKey] == true
		switch {
		case name == "lockfile" && !on:
			sectionAt(mise, []string{"config", "local_files"}, true)[enabledKey] = false
		case name == "tasks" && on:
			sectionAt(section, []string{"required_tasks"}, true)[enabledKey] = true
		case name == "sources" && on:
			for _, check := range []string{"tools", "replacements", "options"} {
				sectionAt(section, []string{check}, true)[enabledKey] = true
			}
			if registries := sectionAt(section, []string{"registries"}, false); registries != nil {
				registries[enabledKey] = true
			}
		}
	}
}
