package mise

import (
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configmise "github.com/getplumber/plumber/v1/pkg/config/mise"
)

type sourcesInput struct {
	Configs      []sourcesConfig            `json:"configs"`
	Lockfiles    map[string]sourcesLockfile `json:"lockfiles"`
	LocalConfigs []string                   `json:"local_configs"`
	Unread       []string                   `json:"unread"`
	Config       sourcesSettings            `json:"config"`
}

type sourcesConfig struct {
	pairing

	Tools           []sourcedTool    `json:"tools"`
	URLReplacements []urlReplacement `json:"url_replacements"`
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

type urlReplacement struct {
	From string `json:"from"`
	To   string `json:"to"`
	Line int    `json:"line"`
}

type sourcesLockfile struct {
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

type sourcesSettings struct {
	Lockfile           bool     `json:"lockfile"`
	TrustedTools       []string `json:"trusted_tools"`
	TrustedRegistries  []string `json:"trusted_registries"`
	TrustedReplacement []string `json:"trusted_replacement"`
	TrustedOptions     []string `json:"trusted_options"`
	ExemptPackages     []string `json:"exempt_packages"`
	ExemptPaths        []string `json:"exempt_paths"`
}

func Sources(cfg *configmise.Mise) check.Check {
	return check.New("sources", "mise.mise.sources", cfg.Sources, func(doc *document.Document) (any, error) {
		input := sourcesInput{
			Configs: []sourcesConfig{}, Lockfiles: map[string]sourcesLockfile{}, LocalConfigs: list(doc.LocalConfigs), Unread: []string{},
			Config: sourcesSettings{
				Lockfile:           cfg.Lockfile.Enabled,
				TrustedTools:       list(cfg.Sources.TrustedTools),
				TrustedReplacement: list(cfg.Sources.TrustedReplacement),
				TrustedOptions:     list(cfg.Sources.TrustedOptions),
				ExemptPackages:     list(cfg.ExemptPackages),
				ExemptPaths:        list(cfg.ExemptPaths),
			},
		}
		if registries := cfg.Sources.TrustedRegistries; registries != nil {
			input.Config.TrustedRegistries = list(*registries)
		}
		for _, f := range doc.Unread {
			input.Unread = append(input.Unread, f.Path)
		}
		matchers := map[string]*matcher[sourcedEntry]{}
		for path, l := range doc.Lockfiles {
			matchers[path] = newMatcher(l, sourceOf)
			input.Lockfiles[path] = sourcesLockfile{Entries: matchers[path].entries, CondaPackages: condaDownloads(l)}
		}
		for _, c := range doc.Configs {
			if !c.Unread {
				input.Configs = append(input.Configs, sourced(doc, c, matchers[c.Lockfile.Path]))
			}
		}
		return input, nil
	}).Reads(need.Configs, need.Lockfiles, need.LocalLockfiles)
}

func sourced(doc *document.Document, c *document.Config, m *matcher[sourcedEntry]) sourcesConfig {
	out := sourcesConfig{pairing: pair(doc, c), Tools: []sourcedTool{}, URLReplacements: []urlReplacement{}}
	for _, r := range c.Settings.URLReplacements {
		out.URLReplacements = append(out.URLReplacements, urlReplacement(r))
	}
	for _, t := range c.Tools {
		out.Tools = append(out.Tools, sourcedTool{Name: t.Name, Entry: m.entry(t), Options: toolOptions(t.Plumber.Options), Line: t.Plumber.Line})
	}
	return out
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
