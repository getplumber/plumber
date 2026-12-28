package model

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/getplumber/plumber/v1/internal/tomldoc"
)

type Lockfile struct {
	Path                string
	LockfileVersion     int64
	LockfileVersionLine int
	Tools               map[string][]LockfileTool
	CondaPackages       []CondaPackage
}

type CondaPackage struct {
	Platform string
	Name     string
	URL      string
	Line     int
}

type LockfileTool struct {
	Version              string
	Backend              string
	Specifiers           []string
	Platforms            []Platform
	UnsupportedPlatforms []string
	Line                 int
}

type Platform struct {
	Name                string
	URL                 string
	URLAPI              string
	Checksum            string
	ProvenanceKinds     []string
	AdditionalArtifacts []Artifact
	Line                int
}

type Artifact struct {
	URL    string
	URLAPI string
}

func ParseLockfile(path string, data []byte) (*Lockfile, error) {
	doc, err := tomldoc.Parse(data)
	if err != nil {
		return nil, err
	}
	l := &Lockfile{Path: path, LockfileVersionLine: doc.Line("lockfile_version"), Tools: map[string][]LockfileTool{}, CondaPackages: condaPackages(doc)}
	if version, ok := doc.Values["lockfile_version"].(int64); ok {
		l.LockfileVersion = version
	}
	all := table(doc.Values, "tools")
	for _, key := range slices.Sorted(maps.Keys(all)) {
		name, value := ToolName(key), all[key]
		switch v := value.(type) {
		case map[string]any:
			l.Tools[name] = append(l.Tools[name], lockedTool(doc, v, "tools", key))
		case []any:
			for i, item := range v {
				if entry, ok := item.(map[string]any); ok {
					l.Tools[name] = append(l.Tools[name], lockedTool(doc, entry, "tools", key, strconv.Itoa(i)))
				}
			}
		}
	}
	return l, nil
}

func lockedTool(doc *tomldoc.Document, entry map[string]any, path ...string) LockfileTool {
	t := LockfileTool{
		Version: text(entry["version"]), Backend: text(entry["backend"]), Specifiers: texts(entry["specifiers"]),
		UnsupportedPlatforms: texts(entry["unsupported_platforms"]), Line: doc.Line(path...),
	}
	add := func(name string, value any, keys ...string) {
		if p, ok := value.(map[string]any); ok {
			t.Platforms = append(t.Platforms, platform(name, p, doc.Line(slices.Concat(path, keys)...)))
		}
	}
	for _, key := range slices.Sorted(maps.Keys(entry)) {
		if name, ok := strings.CutPrefix(key, "platforms."); ok {
			add(name, entry[key], key)
		}
	}
	nested := table(entry, "platforms")
	for _, name := range slices.Sorted(maps.Keys(nested)) {
		add(name, nested[name], "platforms", name)
	}
	return t
}

func platform(name string, values map[string]any, line int) Platform {
	return Platform{
		Name: name, Line: line,
		URL: text(values["url"]), URLAPI: text(values["url_api"]), Checksum: text(values["checksum"]),
		ProvenanceKinds: provenanceKinds(values["provenance"]), AdditionalArtifacts: artifacts(values["additional_artifacts"]),
	}
}

func artifacts(value any) []Artifact {
	items, ok := value.([]any)
	if !ok {
		return nil
	}
	var out []Artifact
	for _, item := range items {
		if a, ok := item.(map[string]any); ok {
			out = append(out, Artifact{URL: text(a["url"]), URLAPI: text(a["url_api"])})
		}
	}
	return out
}

func condaPackages(doc *tomldoc.Document) []CondaPackage {
	const section = "conda-packages"
	var out []CondaPackage
	platforms := table(doc.Values, section)
	for _, platform := range slices.Sorted(maps.Keys(platforms)) {
		packages := table(platforms, platform)
		for _, name := range slices.Sorted(maps.Keys(packages)) {
			out = append(out, CondaPackage{
				Platform: platform, Name: name, URL: text(table(packages, name)["url"]), Line: doc.Line(section, platform, name),
			})
		}
	}
	return out
}

func provenanceKinds(value any) []string {
	switch v := value.(type) {
	case string:
		if v != "" {
			return []string{v}
		}
	case map[string]any:
		return slices.Sorted(maps.Keys(v))
	}
	return nil
}
