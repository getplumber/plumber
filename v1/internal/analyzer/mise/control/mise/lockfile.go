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
	Path     string          `json:"path"`
	Tools    []lockingTool   `json:"tools"`
	Lockfile pairedLockfile  `json:"lockfile"`
	Settings []lockfileSetBy `json:"settings"`
}

type pairedLockfile struct {
	Path  string `json:"path"`
	Known bool   `json:"known"`
}

type lockfileSetBy struct {
	Path     string `json:"path"`
	Lockfile bool   `json:"lockfile"`
	Line     int    `json:"line"`
}

type lockingTool struct {
	Name     string       `json:"name"`
	Request  string       `json:"request"`
	Unquoted bool         `json:"unquoted"`
	OS       []osSelector `json:"os"`
	Line     int          `json:"line"`
	Entry    string       `json:"entry"`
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
		input := lockfileInput{
			Configs:      []lockingConfig{},
			Lockfiles:    map[string]*lockfile{},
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
		unread := map[string]bool{}
		for _, f := range doc.Unread {
			unread[f.Path] = true
		}
		for path, l := range doc.Lockfiles {
			input.Lockfiles[path] = &lockfile{Version: l.LockfileVersion, Line: l.LockfileVersionLine, Entries: map[string]entry{}}
		}
		for _, c := range doc.Configs {
			if c.Unread {
				continue
			}
			path := c.Lockfile.Path
			out := lockingConfig{
				Path: c.Path, Tools: []lockingTool{}, Settings: []lockfileSetBy{},
				Lockfile: pairedLockfile{Path: path, Known: c.Lockfile.Known && !unread[path]},
			}
			for _, by := range c.Lockfile.SetBy {
				out.Settings = append(out.Settings, lockfileSetBy{Path: by.Path, Lockfile: *by.Settings.Lockfile, Line: by.Settings.LockfileLine})
			}
			for _, t := range c.Tools {
				out.Tools = append(out.Tools, lockingTool{
					Name: t.Name, Request: t.Request(), Unquoted: t.Unquoted, OS: selectors(t.OS), Line: t.Line,
					Entry: input.Lockfiles[path].entry(doc.Lockfiles[path], t),
				})
			}
			input.Configs = append(input.Configs, out)
		}
		return input, nil
	}).Reads(need.Configs, need.Lockfiles, need.ToolVersions)
}

func list(values []string) []string {
	return append([]string{}, values...)
}

func (l *lockfile) entry(from *model.Lockfile, t model.Tool) string {
	if l == nil {
		return ""
	}
	name := model.ToolName(t.Name)
	key := name + " " + t.Request()
	if _, ok := l.Entries[key]; ok {
		return key
	}
	found := from.Find(name, t.Request())
	if found == nil {
		return ""
	}
	e := entry{
		Name: name, Version: found.Version, Backend: found.Backend, Line: found.Line,
		Platforms: []lockedPlatform{}, UnsupportedPlatforms: list(found.UnsupportedPlatforms),
	}
	for _, p := range found.Platforms {
		e.Platforms = append(e.Platforms, lockedPlatform{
			Name: p.Name, URL: cmp.Or(p.URL, p.URLAPI), Checksum: p.Checksum, Provenance: list(p.ProvenanceKinds), Line: p.Line,
		})
	}
	l.Entries[key] = e
	return key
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
		project := model.Parent(file.Path)
		f := toolVersions{Path: file.Path, Known: !unread[project], Tools: []asdfTool{}, Declared: declared[project]}
		if f.Declared == nil {
			f.Declared = map[string]any{}
		}
		for _, t := range file.Tools {
			f.Tools = append(f.Tools, asdfTool{Name: t.Name, MiseName: model.ToolName(t.Name), Line: t.Line})
		}
		out = append(out, f)
	}
	return out
}
