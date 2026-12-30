package lockfile

import (
	"cmp"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
)

type installingConfig struct {
	policyinput.Pairing

	Tools []installedTool `json:"tools"`
}

type installedTool struct {
	Name  string       `json:"name"`
	OS    []osSelector `json:"os"`
	Entry string       `json:"entry"`
}

type osSelector struct {
	Name string `json:"name"`
	Arch string `json:"arch"`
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

func lockedEntries(doc *document.Document) (configs []installingConfig, lockfiles map[string]map[string]entry) {
	configs, lockfiles = []installingConfig{}, map[string]map[string]entry{}
	collectors := map[string]*policyinput.EntryCollector[entry]{}
	for path, l := range doc.Lockfiles {
		collectors[path] = policyinput.NewEntryCollector(l, mergedEntry)
	}
	for c := range doc.ReadConfigs() {
		out := installingConfig{Pairing: policyinput.Pair(c), Tools: []installedTool{}}
		for _, t := range c.Tools {
			out.Tools = append(out.Tools, installedTool{Name: t.Name, OS: selectors(t.OS), Entry: collectors[c.Lockfile.Path].Add(t)})
		}
		configs = append(configs, out)
	}
	for path, c := range collectors {
		lockfiles[path] = c.Entries()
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
				Name: p.Name, URL: cmp.Or(p.URL, p.URLAPI), Checksum: p.Checksum, Provenance: policyinput.List(p.Plumber.ProvenanceKinds), Line: p.Plumber.Line,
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

func platforms(entries []string) []string {
	out := []string{}
	for _, s := range selectors(entries) {
		out = append(out, strings.TrimSuffix(s.Name+"-"+s.Arch, "-"))
	}
	return out
}

var (
	osNames   = map[string]string{"darwin": "macos", "win": "windows"}
	archNames = map[string]string{"x86_64": "x64", "amd64": "x64", "aarch64": "arm64"}
)
