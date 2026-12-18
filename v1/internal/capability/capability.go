package capability

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/glob"
	"github.com/getplumber/plumber/v1/pkg/config"
)

const (
	Images                 = "images"
	GitlabIncludeTemplate  = "gitlab_include_template"
	GitlabIncludeComponent = "gitlab_include_component"
	GitlabIncludeProject   = "gitlab_include_project"
	GitlabReportTypes      = "gitlab_report_types"
	GitlabKeywords         = "gitlab_keywords"
	GithubActions          = "github_actions"
	GithubPermissions      = "github_permissions"
	GithubExpressions      = "github_expressions"
	Commands               = "commands"
	WrapperScript          = "wrapper_script"
)

type Capability struct {
	Name     string `json:"name"`
	Tool     string `json:"tool"`
	Evidence string `json:"evidence"`
}

type Subjects struct {
	Images      []string
	Templates   []string
	Components  []string
	Projects    []string
	Reports     []string
	Keywords    []string
	Actions     []string
	Permissions []string
	Expressions []string
	Lines       []string
	Wrapped     func() []string
}

type Compiled struct {
	name        string
	recognizers []recognizer
}

type recognizer struct {
	tool   string
	fields []field
}

type field struct {
	name     string
	patterns []pattern
}

type pattern struct {
	source string
	glob   *glob.Glob
}

func Compile(decls []config.Capability, warn func(string)) []Compiled {
	out := make([]Compiled, 0, len(decls))
	for _, d := range decls {
		c := Compiled{name: d.Name}
		for _, r := range d.Recognizers {
			compile := func(name string, patterns []string) field {
				f := field{name: name}
				for _, p := range patterns {
					g, err := glob.Compile(p)
					if err != nil {
						warn(fmt.Sprintf("capability %q: recognizer %q: %s pattern %q isn't a valid glob, so it's skipped: %v", d.Name, r.Tool, name, p, err))
						continue
					}
					f.patterns = append(f.patterns, pattern{source: p, glob: g})
				}
				return f
			}
			commands := compile(Commands, r.Commands)
			c.recognizers = append(c.recognizers, recognizer{tool: r.Tool, fields: []field{
				compile(Images, r.Images),
				compile(GitlabIncludeTemplate, r.GitlabIncludeTemplate),
				compile(GitlabIncludeComponent, r.GitlabIncludeComponent),
				compile(GitlabIncludeProject, r.GitlabIncludeProject),
				compile(GitlabReportTypes, r.GitlabReportTypes),
				compile(GitlabKeywords, r.GitlabKeywords),
				compile(GithubActions, lower(r.GithubActions)),
				compile(GithubPermissions, r.GithubPermissions),
				compile(GithubExpressions, lower(r.GithubExpressions)),
				commands,
				{name: WrapperScript, patterns: commands.patterns},
			}})
		}
		out = append(out, c)
	}
	return out
}

func lower(patterns []string) []string {
	out := make([]string, len(patterns))
	for i, p := range patterns {
		out[i] = strings.ToLower(p)
	}
	return out
}

func Recognize(decls []Compiled, s *Subjects) []Capability {
	var out []Capability
	for _, c := range decls {
		if found, ok := c.match(s); ok {
			out = append(out, found)
		}
	}
	return out
}

func (c Compiled) match(s *Subjects) (Capability, bool) {
	for _, r := range c.recognizers {
		for _, f := range r.fields {
			if len(f.patterns) == 0 {
				continue
			}
			subjects := s.of(f.name)
			for _, p := range f.patterns {
				if slices.ContainsFunc(subjects, p.glob.Match) {
					return Capability{Name: c.name, Tool: cmp.Or(r.tool, p.source), Evidence: f.name}, true
				}
			}
		}
	}
	return Capability{}, false
}

func (s *Subjects) of(name string) []string {
	switch name {
	case Images:
		return s.Images
	case GitlabIncludeTemplate:
		return s.Templates
	case GitlabIncludeComponent:
		return s.Components
	case GitlabIncludeProject:
		return s.Projects
	case GitlabReportTypes:
		return s.Reports
	case GitlabKeywords:
		return s.Keywords
	case GithubActions:
		return s.Actions
	case GithubPermissions:
		return s.Permissions
	case GithubExpressions:
		return s.Expressions
	case Commands:
		return s.Lines
	}
	if s.Wrapped == nil {
		return nil
	}
	return s.Wrapped()
}
