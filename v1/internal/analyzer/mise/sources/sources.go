// Package sources prepares what the checks of mise.sources decide on.
package sources

import (
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
	configmise "github.com/getplumber/plumber/v1/internal/config/mise"
)

type sourcedConfig struct {
	policyinput.Pairing

	Tools []sourcedTool `json:"tools"`
}

type sourcedTool struct {
	Name    string       `json:"name"`
	Entry   string       `json:"entry"`
	Options []toolOption `json:"options"`
	Line    int          `json:"line"`
}

type toolOption struct {
	Path []string `json:"path"`
	URLs []string `json:"urls"`
	Line int      `json:"line"`
}

type sourcedLockfile struct {
	Entries       map[string]sourcedEntry `json:"entries"`
	CondaPackages []download              `json:"conda_packages"`
}

type sourcedEntry struct {
	Backends  []lockedBackend `json:"backends"`
	Downloads []download      `json:"downloads"`
}

type lockedBackend struct {
	Name    string       `json:"name"`
	Options []toolOption `json:"options"`
	Line    int          `json:"line"`
}

type download struct {
	Name     string `json:"name"`
	Platform string `json:"platform"`
	URL      string `json:"url"`
	URLAPI   string `json:"url_api"`
	Line     int    `json:"line"`
}

type trustedInput struct {
	Configs         []sourcedConfig            `json:"configs"`
	LockfileSources map[string]sourcedLockfile `json:"lockfile_sources"`
	Config          trustSettings              `json:"config"`
}

type trustSettings struct {
	policyinput.Exemptions

	Trusted      []string `json:"trusted"`
	TrustedTools []string `json:"trusted_tools"`
}

func trustedInputOf(doc *document.Document, trusted []string, tools configmise.Trust, exempt policyinput.Exemptions) trustedInput {
	configs, lockfiles := sourced(doc)
	in := trustedInput{Configs: configs, LockfileSources: lockfiles, Config: trustSettings{Exemptions: exempt, Trusted: policyinput.List(trusted)}}
	if tools.Enabled {
		in.Config.TrustedTools = policyinput.List(tools.Trusted)
	}
	return in
}

func sourced(doc *document.Document) (configs []sourcedConfig, lockfiles map[string]sourcedLockfile) {
	configs, lockfiles = []sourcedConfig{}, map[string]sourcedLockfile{}
	collectors := map[string]*policyinput.EntryCollector[sourcedEntry]{}
	for path, l := range doc.Lockfiles {
		collectors[path] = policyinput.NewEntryCollector(l, sourceOf)
	}
	for c := range doc.ReadConfigs() {
		out := sourcedConfig{Pairing: policyinput.Pair(c), Tools: []sourcedTool{}}
		for _, t := range c.Tools {
			out.Tools = append(out.Tools, sourcedTool{Name: t.Name, Entry: collectors[c.Lockfile.Path].Add(t), Options: toolOptions(t.Plumber.Options), Line: t.Plumber.Line})
		}
		configs = append(configs, out)
	}
	for path, c := range collectors {
		lockfiles[path] = sourcedLockfile{Entries: c.Entries(), CondaPackages: condaDownloads(doc.Lockfiles[path])}
	}
	return configs, lockfiles
}

func sourceOf(name string, found []model.LockfileTool) sourcedEntry {
	out := sourcedEntry{Backends: []lockedBackend{}, Downloads: []download{}}
	for _, t := range found {
		if backend, options := model.SplitOptions(t.Backend, t.Plumber.Line); backend != "" {
			out.Backends = append(out.Backends, lockedBackend{Name: backend, Options: toolOptions(options), Line: t.Plumber.Line})
		}
		for _, p := range t.Platforms {
			for _, a := range slices.Insert(slices.Clone(p.AdditionalArtifacts), 0, model.Artifact{URL: p.URL, URLAPI: p.URLAPI}) {
				out.Downloads = append(out.Downloads, download{Name: name, Platform: p.Name, URL: a.URL, URLAPI: a.URLAPI, Line: p.Plumber.Line})
			}
		}
	}
	return out
}

func condaDownloads(l *model.Lockfile) []download {
	out := []download{}
	for _, p := range l.CondaPackages {
		out = append(out, download{Name: p.Name, Platform: p.Platform, URL: p.URL, Line: p.Plumber.Line})
	}
	return out
}

func toolOptions(options []model.Option) []toolOption {
	out := []toolOption{}
	for _, o := range options {
		urls := []string{o.Value}
		switch {
		case o.Path[0] == "install_env":
			urls = listedURLs(o.Value)
		case strings.HasSuffix(o.Path[0], "_args"):
			urls = argumentURLs(o.Value)
		}
		out = append(out, toolOption{Path: o.Path, URLs: urls, Line: o.Line})
	}
	return out
}

var writtenURL = regexp.MustCompile(`(?i)(?:git\+)?(?:https?|ssh|file|ftp)://\S+`)

func listedURLs(value string) []string {
	split := func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune(`,|`, r) }
	out := []string{}
	for word := range strings.FieldsFuncSeq(value, split) {
		if u := writtenURL.FindString(word); u != "" {
			word = u
		}
		out = append(out, word)
	}
	if len(out) == 0 {
		return []string{value}
	}
	return out
}

func argumentURLs(arguments string) []string {
	split := func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune(`'"=`, r) }
	out := []string{}
	for word := range strings.FieldsFuncSeq(arguments, split) {
		if !strings.Contains(word, "://") {
			continue
		}
		if u := writtenURL.FindString(word); u != "" {
			word = u
		}
		out = append(out, word)
	}
	return out
}
