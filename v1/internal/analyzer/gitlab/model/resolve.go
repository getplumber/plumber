package model

import (
	"cmp"
	"fmt"
	"io/fs"
	"slices"

	"gopkg.in/yaml.v3"
)

type Pipeline struct {
	ConfigPath string
	Files      fs.FS
	Merged     []byte
	Includes   []Include
	LintError  error
}

type Project struct {
	Path          string `json:"path"`
	Host          string `json:"host"`
	RegistryHost  string `json:"registry_host"`
	DefaultBranch string `json:"default_branch"`
}

type LintInclude struct {
	Type     string
	Location string
}

type Include struct {
	LintInclude
	RefFacts

	Project      string
	Ref          string
	ReportedFile string
	InProject    bool
	Origin       Origin
	Data         []byte
	Err          error
}

func Resolve(main Source, includes []Source, merged []byte) (*Config, error) {
	located, err := merge(main, includes)
	if err != nil {
		return nil, err
	}
	at := located.locations()
	c, err := Build(Decode(main.File, merged), nil)
	if err != nil {
		return nil, fmt.Errorf("the resolved pipeline: %w", err)
	}
	for i := range c.Jobs {
		j, l := &c.Jobs[i], at[c.Jobs[i].Name]
		j.File, j.Line = l.File, l.Line
		locate(j.Image, l.Image)
		locateFunctions(j, l.Functions)
		locateVariables(j.Variables, l.Variables, j.File, j.Line)
		locateScripts(j, l.Scripts)
		locateServices(j, l.Services)
		j.Origin, j.Include, j.Project, j.Overrides, j.InInclude = l.Origin, l.Include, l.Project, l.Overrides, l.InInclude
		j.OwnRules = l.OwnRules && slices.Equal(l.Conditions, j.Conditions)
		locateTags(j, l.Tags, located.Path)
		locateKeyword(j.AllowFailure, l.AllowFailure, j)
		locateKeyword(j.When, l.When, j)
		for i := range j.Rules {
			var at *Keyword
			if i < len(l.Rules) {
				at = &l.Rules[i]
			}
			locateKeyword(&j.Rules[i], at, j)
		}
	}
	locate(c.Default, located.Default)
	locateVariables(c.Variables, located.Variables, "", 0)
	c.ProjectFiles = located.ProjectFiles
	c.Problems = located.Problems
	for _, msg := range c.reached {
		c.Problems = append(c.Problems, Problem{File: main.File, Message: "the resolved pipeline: " + msg})
	}
	return c, nil
}

func (c *Config) locations() map[string]Job {
	at := map[string]Job{}
	if c.root == nil {
		return at
	}
	c.globals()
	c.eachJob(func(key *yaml.Node) {
		at[key.Value] = c.job(key)
	})
	return at
}

func locate(img, at *Image) {
	if img == nil {
		return
	}
	img.File, img.Line = "", 0
	if at != nil {
		img.File, img.Line = at.File, at.Line
	}
}

func locateKeyword(k, at *Keyword, j *Job) {
	if k == nil {
		return
	}
	k.File, k.Line = j.File, j.Line
	if at != nil && at.Value == k.Value {
		k.File, k.Line = at.File, at.Line
	}
}

func locateTags(j *Job, at []Keyword, path string) {
	for i := range j.Tags {
		t := &j.Tags[i]
		t.File, t.Line = cmp.Or(j.File, path), j.Line
		if k := slices.IndexFunc(at, func(l Keyword) bool { return l.Value == t.Value }); k >= 0 {
			t.File, t.Line = at[k].File, at[k].Line
		}
	}
}

func locateFunctions(j *Job, at []Function) {
	for i := range j.Functions {
		f := &j.Functions[i]
		f.File, f.Line = j.File, j.Line
		if i < len(at) && at[i].Ref == f.Ref {
			f.File, f.Line = at[i].File, at[i].Line
		}
	}
}

func locateVariables(vars, at map[string]Variable, file string, line int) {
	for name, v := range vars {
		v.File, v.Line, v.Unlocated = file, line, true
		if l, ok := at[name]; ok {
			v.File, v.Line, v.Unlocated = l.File, l.Line, false
		}
		vars[name] = v
	}
}

func locateScripts(j *Job, at []Script) {
	for i := range j.Scripts {
		s := &j.Scripts[i]
		s.File, s.Line = j.File, j.Line
		if i < len(at) && at[i].Text == s.Text {
			s.File, s.Line = at[i].File, at[i].Line
		}
	}
}

func locateServices(j *Job, at []Image) {
	for i := range j.Services {
		s := &j.Services[i]
		s.File, s.Line = j.File, j.Line
		if i < len(at) && at[i].Ref == s.Ref {
			s.File, s.Line = at[i].File, at[i].Line
		}
	}
}
