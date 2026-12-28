package mise

import (
	"cmp"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configmise "github.com/getplumber/plumber/v1/pkg/config/mise"
)

type lockfileInput struct {
	Configs      []lockingConfig      `json:"configs"`
	Lockfiles    map[string]*lockfile `json:"lockfiles"`
	ToolVersions []toolVersions       `json:"tool_versions"`
	LocalConfigs []string             `json:"local_configs"`
	Config       lockfileSettings     `json:"config"`
}

type lockingConfig struct {
	pairing

	Tools []lockingTool `json:"tools"`
}

type lockingTool struct {
	requestedTool

	OS    []osSelector `json:"os"`
	Entry string       `json:"entry"`
}

type osSelector struct {
	Name string `json:"name"`
	Arch string `json:"arch"`
}

type lockfile struct {
	Version int64            `json:"version"`
	Line    int              `json:"line"`
	Entries map[string]entry `json:"entries"`
}

type entry struct {
	Name                 string           `json:"name"`
	Version              string           `json:"version"`
	Backend              string           `json:"backend"`
	Line                 int              `json:"line"`
	Platforms            []lockedPlatform `json:"platforms"`
	UnsupportedPlatforms []string         `json:"unsupported_platforms"`
}

type lockedPlatform struct {
	Name       string   `json:"name"`
	URL        string   `json:"url"`
	Checksum   string   `json:"checksum"`
	Provenance []string `json:"provenance"`
	Line       int      `json:"line"`
}

type toolVersions struct {
	Path     string         `json:"path"`
	Known    bool           `json:"known"`
	Tools    []asdfTool     `json:"tools"`
	Declared map[string]any `json:"declared"`
}

type asdfTool struct {
	Name     string `json:"name"`
	MiseName string `json:"mise_name"`
	Line     int    `json:"line"`
}

type lockfileSettings struct {
	RequireChecksums       bool     `json:"require_checksums"`
	RequireProvenance      []string `json:"require_provenance"`
	TrustedProvenance      []string `json:"trusted_provenance"`
	RequiredPlatforms      []string `json:"required_platforms"`
	MinimumLockfileVersion int      `json:"minimum_lockfile_version"`
	ExemptPackages         []string `json:"exempt_packages"`
	ExemptPaths            []string `json:"exempt_paths"`
}

func Lockfile(cfg *configmise.Mise) check.Check {
	return check.New("lockfile", "mise.mise.lockfile", cfg.Lockfile, func(doc *document.Document) (any, error) {
		configs, lockfiles := locking(doc)
		input := lockfileInput{
			Configs:      configs,
			Lockfiles:    lockfiles,
			ToolVersions: asdfFiles(doc),
			LocalConfigs: list(doc.LocalConfigs),
			Config: lockfileSettings{
				RequireChecksums:  cfg.Lockfile.RequireChecksums,
				RequireProvenance: list(cfg.Lockfile.RequireProvenance),
				TrustedProvenance: list(cfg.Lockfile.Trusted()),
				RequiredPlatforms: list(cfg.Lockfile.RequiredPlatforms),
				ExemptPackages:    list(cfg.ExemptPackages),
				ExemptPaths:       list(cfg.ExemptPaths),
			},
		}
		if minimum := cfg.Lockfile.MinimumLockfileVersion; minimum != nil {
			input.Config.MinimumLockfileVersion = *minimum
		}
		return input, nil
	}).Reads(need.Configs, need.Lockfiles, need.ToolVersions)
}

func locking(doc *document.Document) (configs []lockingConfig, lockfiles map[string]*lockfile) {
	configs, lockfiles = []lockingConfig{}, map[string]*lockfile{}
	matchers := map[string]*matcher[entry]{}
	for path, l := range doc.Lockfiles {
		matchers[path] = newMatcher(l, mergedEntry)
		lockfiles[path] = &lockfile{Version: l.LockfileVersion, Line: l.Plumber.LockfileVersionLine, Entries: matchers[path].entries}
	}
	for _, c := range doc.Configs {
		if c.Unread {
			continue
		}
		out := lockingConfig{pairing: pair(doc, c), Tools: []lockingTool{}}
		for _, t := range c.Tools {
			out.Tools = append(out.Tools, lockingTool{requestedTool: requested(t), OS: selectors(t.OS), Entry: matchers[c.Lockfile.Path].entry(t)})
		}
		configs = append(configs, out)
	}
	return configs, lockfiles
}

func mergedEntry(name string, found []model.LockfileTool) entry {
	first := found[0]
	e := entry{
		Name: name, Version: first.Version, Backend: first.Backend, Line: first.Plumber.Line,
		Platforms: []lockedPlatform{}, UnsupportedPlatforms: []string{},
	}
	for _, t := range found {
		e.UnsupportedPlatforms = append(e.UnsupportedPlatforms, t.UnsupportedPlatforms...)
		for _, p := range t.Platforms {
			e.Platforms = append(e.Platforms, lockedPlatform{
				Name: p.Name, URL: cmp.Or(p.URL, p.URLAPI), Checksum: p.Checksum, Provenance: list(p.Plumber.ProvenanceKinds), Line: p.Plumber.Line,
			})
		}
	}
	return e
}

func selectors(entries []string) []osSelector {
	out := []osSelector{}
	for _, e := range entries {
		name, arch, _ := strings.Cut(e, "/")
		out = append(out, osSelector{Name: cmp.Or(osNames[name], name), Arch: cmp.Or(archNames[arch], arch)})
	}
	return out
}

var (
	osNames   = map[string]string{"darwin": "macos", "win": "windows"}
	archNames = map[string]string{"x86_64": "x64", "amd64": "x64", "aarch64": "arm64"}
)

func asdfFiles(doc *document.Document) []toolVersions {
	declared := map[string]map[string]any{}
	unread := map[string]bool{}
	for _, folder := range doc.UnreadFolders {
		unread[model.FolderProject(folder)] = true
	}
	for _, c := range doc.Configs {
		project := c.Location.Project
		unread[project] = unread[project] || c.Unread
		for _, t := range c.Tools {
			if declared[project] == nil {
				declared[project] = map[string]any{}
			}
			declared[project][model.ToolName(t.Name)] = struct{}{}
		}
	}
	out := []toolVersions{}
	for _, file := range doc.ToolVersions {
		project := model.Parent(file.Plumber.Path)
		f := toolVersions{Path: file.Plumber.Path, Known: !unread[project], Tools: []asdfTool{}, Declared: declared[project]}
		if f.Declared == nil {
			f.Declared = map[string]any{}
		}
		for _, t := range file.Tools {
			f.Tools = append(f.Tools, asdfTool{Name: t.Name, MiseName: model.ToolName(t.Name), Line: t.Plumber.Line})
		}
		out = append(out, f)
	}
	return out
}
