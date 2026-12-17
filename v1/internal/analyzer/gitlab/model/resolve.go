package model

import (
	"fmt"
	"io/fs"

	"gopkg.in/yaml.v3"
)

type Pipeline struct {
	Project    Project
	ConfigPath string
	Files      fs.FS
	Merged     []byte
	Includes   []Include
	Variables  map[string]Variable
	LintError  error
}

type Project struct {
	Path         string `json:"path"`
	Host         string `json:"host"`
	RegistryHost string `json:"registry_host"`
}

type Include struct {
	Type     string
	Location string
	File     string
	Data     []byte
	Err      error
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
	}
	locate(c.Default, located.Default)
	c.Problems = located.Problems
	return c, nil
}

func (c *Config) locations() map[string]Job {
	at := map[string]Job{}
	if c.root == nil {
		return at
	}
	c.Default = c.defaultImage()
	c.eachJob(func(key *yaml.Node) {
		chain, complete := c.chain(key.Value, nil)
		img, _ := c.chainImage(chain, complete)
		at[key.Value] = Job{File: c.files[key], Line: key.Line, Image: img, Functions: c.functions(chain)}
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

func locateFunctions(j *Job, at []Function) {
	for i := range j.Functions {
		f := &j.Functions[i]
		f.File, f.Line = j.File, j.Line
		if i < len(at) && at[i].Ref == f.Ref {
			f.File, f.Line = at[i].File, at[i].Line
		}
	}
}
