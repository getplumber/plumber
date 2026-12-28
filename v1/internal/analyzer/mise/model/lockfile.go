package model

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/getplumber/plumber/v1/internal/tomldoc"
)

type Lockfile struct {
	LockfileVersion int64
	Tools           map[string][]LockfileTool
	CondaPackages   []CondaPackage

	Plumber LockfileFacts
}

type CondaPackage struct {
	Platform string
	Name     string
	URL      string

	Plumber CondaPackageFacts
}

type LockfileTool struct {
	Version              string
	Backend              string
	Specifiers           []string
	Platforms            []Platform
	UnsupportedPlatforms []string

	Plumber LockfileToolFacts
}

type Platform struct {
	Name                string
	URL                 string
	URLAPI              string
	Checksum            string
	AdditionalArtifacts []Artifact

	Plumber PlatformFacts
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
	l := &Lockfile{Tools: map[string][]LockfileTool{}, CondaPackages: condaPackages(doc), Plumber: LockfileFacts{Path: path, LockfileVersionLine: doc.Line("lockfile_version")}}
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
		UnsupportedPlatforms: texts(entry["unsupported_platforms"]), Plumber: LockfileToolFacts{Line: doc.Line(path...)},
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
		Name: name, URL: text(values["url"]), URLAPI: text(values["url_api"]), Checksum: text(values["checksum"]),
		AdditionalArtifacts: artifacts(values["additional_artifacts"]),
		Plumber:             PlatformFacts{Line: line, ProvenanceKinds: provenanceKinds(values["provenance"])},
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
				Platform: platform, Name: name, URL: text(table(packages, name)["url"]), Plumber: CondaPackageFacts{Line: doc.Line(section, platform, name)},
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
