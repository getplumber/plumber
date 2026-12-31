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
	External   *ExternalConfig
	Merged     []byte
	Includes   []ResolvedInclude
	LintError  error
}

type ExternalConfig struct {
	Files   fs.FS
	Path    string
	Address func(file string) string
	Origin  Origin
}

func (p *Pipeline) ReadConfig() ([]byte, error) {
	if p.External != nil {
		return fs.ReadFile(p.External.Files, p.External.Path)
	}
	return fs.ReadFile(p.Files, p.ConfigPath)
}

type ResolvedInclude struct {
	Type     string
	Location string
	Project  string
	Ref      string

	Plumber ResolvedIncludeFacts
}

func Resolve(main Source, includes []Source, merged []byte) (*Config, error) {
	located, err := merge(main, includes)
	if err != nil {
		return nil, err
	}
	at := located.locations()
	if located.Plumber.Unread != nil {
		return located, nil
	}
	c, err := Build(Decode(main.File, merged), nil)
	if err != nil {
		return nil, fmt.Errorf("the resolved pipeline: %w", err)
	}
	if p := c.Plumber.Unread; p != nil {
		c.Plumber.Unread = &Problem{File: p.File, Message: "the resolved pipeline: " + p.Message}
		return c, nil
	}
	for i := range c.Jobs {
		j, l := &c.Jobs[i], at[c.Jobs[i].Name]
		j.Plumber.File, j.Plumber.Line = l.Plumber.File, l.Plumber.Line
		locate(j.Image, l.Image)
		locateFunctions(j, l.Plumber.Functions)
		locateVariables(j.Variables, l.Variables, j.Plumber.File, j.Plumber.Line)
		locateScripts(j, l.Plumber.Scripts)
		locateServices(j, l.Services)
		locateCaches(j, l.Caches)
		j.Plumber.Origin, j.Plumber.Include, j.Plumber.Project, j.Plumber.Overrides, j.Plumber.InInclude = l.Plumber.Origin, l.Plumber.Include, l.Plumber.Project, l.Plumber.Overrides, l.Plumber.InInclude
		j.Plumber.OwnRules = l.Plumber.OwnRules && slices.Equal(l.Rules, j.Rules)
		locateTags(j, l.Tags, located.Plumber.Path)
		locateKeyword(j.AllowFailure, l.AllowFailure, j)
		locateKeyword(j.When, l.When, j)
		for i := range j.Plumber.RuleWhens {
			var at *Keyword
			if i < len(l.Plumber.RuleWhens) {
				at = &l.Plumber.RuleWhens[i]
			}
			locateKeyword(&j.Plumber.RuleWhens[i], at, j)
		}
	}
	locate(c.Plumber.DefaultImage, located.Plumber.DefaultImage)
	locateVariables(c.Variables, located.Variables, "", 0)
	c.Plumber.ProjectFiles = located.Plumber.ProjectFiles
	c.Plumber.HiddenJobs = located.redefinedHiddenJobs()
	c.Plumber.Problems = located.Plumber.Problems
	return c, nil
}

func (c *Config) locations() map[string]Job {
	at := map[string]Job{}
	if c.root == nil || c.Plumber.Unread != nil {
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
	img.Plumber.File, img.Plumber.Line = "", 0
	if at != nil {
		img.Plumber.File, img.Plumber.Line = at.Plumber.File, at.Plumber.Line
	}
}

func locateKeyword(k, at *Keyword, j *Job) {
	if k == nil {
		return
	}
	k.File, k.Line = j.Plumber.File, j.Plumber.Line
	if at != nil && at.Value == k.Value {
		k.File, k.Line = at.File, at.Line
	}
}

func locateTags(j *Job, at []Keyword, path string) {
	written := map[string]Keyword{}
	for _, t := range slices.Backward(at) {
		written[t.Value] = t
	}
	for i := range j.Tags {
		t := &j.Tags[i]
		t.File, t.Line = cmp.Or(j.Plumber.File, path), j.Plumber.Line
		if w, ok := written[t.Value]; ok {
			t.File, t.Line = w.File, w.Line
		}
	}
}

func locateFunctions(j *Job, at []Function) {
	for i := range j.Plumber.Functions {
		f := &j.Plumber.Functions[i]
		f.File, f.Line = j.Plumber.File, j.Plumber.Line
		if i < len(at) && at[i].Ref == f.Ref {
			f.File, f.Line = at[i].File, at[i].Line
		}
	}
}

func locateVariables(vars, at map[string]Variable, file string, line int) {
	for name, v := range vars {
		v.Plumber.File, v.Plumber.Line, v.Plumber.Unlocated = file, line, true
		if l, ok := at[name]; ok {
			v.Plumber.File, v.Plumber.Line, v.Plumber.Unlocated = l.Plumber.File, l.Plumber.Line, false
		}
		vars[name] = v
	}
}

func locateScripts(j *Job, at []Script) {
	for i := range j.Plumber.Scripts {
		s := &j.Plumber.Scripts[i]
		s.File, s.Line = j.Plumber.File, j.Plumber.Line
		if i < len(at) && at[i].Text == s.Text {
			s.File, s.Line = at[i].File, at[i].Line
		}
	}
}

func locateServices(j *Job, at []Image) {
	for i := range j.Services {
		s := &j.Services[i]
		s.Plumber.File, s.Plumber.Line = j.Plumber.File, j.Plumber.Line
		if i < len(at) && at[i].Name == s.Name {
			s.Plumber.File, s.Plumber.Line = at[i].Plumber.File, at[i].Plumber.Line
		}
	}
}

func locateCaches(j *Job, at []Cache) {
	for i := range j.Caches {
		c := &j.Caches[i]
		c.Plumber.File, c.Plumber.Line = j.Plumber.File, j.Plumber.Line
		var unprotect *Keyword
		if i < len(at) && at[i].Plumber.Name == c.Plumber.Name {
			c.Plumber.File, c.Plumber.Line, unprotect = at[i].Plumber.File, at[i].Plumber.Line, at[i].Unprotect
		}
		locateKeyword(c.Unprotect, unprotect, j)
	}
}
