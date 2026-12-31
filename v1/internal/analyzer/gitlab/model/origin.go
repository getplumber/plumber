package model

import (
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

const Hardcoded = "hardcoded"

type Origin struct {
	Kind     string
	Location string
	Project  string
	Ref      string
}

type inclusion struct {
	file  string
	known bool
}

var overridingKeys = []string{
	afterScript, "allow_failure", "artifacts", beforeScript, "cache", "coverage", "dast_configuration",
	"dependencies", "environment", "identity", "image", "inherit", "interruptible", "manual_confirmation", "needs",
	"pages", "parallel", "release", "resource_group", "retry", "rules", "script", "secrets", "services", "stage",
	"tags", "timeout", "trigger", "when",
}

func (c *Config) own(file string) bool {
	return slices.Contains(c.Plumber.ProjectFiles, file)
}

func (c *Config) origin(key *yaml.Node) (o Origin, overrides []string) {
	in := c.included(key.Value)
	switch {
	case !in.known:
		return Origin{}, nil
	case in.file == "":
		return Origin{Kind: Hardcoded}, nil
	case !slices.ContainsFunc(c.defs[key.Value], c.own):
		return c.origins[in.file], nil
	}
	return c.origins[in.file], c.overrides(c.top(key.Value).node, false)
}

func (c *Config) redefinedHiddenJobs() []Job {
	if c.root == nil {
		return nil
	}
	var jobs []Job
	yamldoc.Pairs(c.root, func(key, node *yaml.Node) {
		files := c.defs[key.Value]
		if !strings.HasPrefix(key.Value, ".") || !slices.ContainsFunc(files, c.own) {
			return
		}
		var origins []Origin
		for _, f := range files {
			if o := c.origins[f]; !c.own(f) && !slices.Contains(origins, o) {
				origins = append(origins, o)
			}
		}
		if len(origins) == 0 {
			return
		}
		overrides := c.overrides(node, false)
		for _, o := range origins {
			jobs = append(jobs, Job{Name: key.Value, Plumber: JobFacts{
				File: c.files[key], Line: key.Line, InInclude: true, Overrides: overrides,
				Origin: o.Kind, Include: o.Location, Project: o.Project,
			}})
		}
	})
	return jobs
}

func (c *Config) included(name string) inclusion {
	in, ok := c.inclusions[name]
	if !ok {
		c.inclusions[name] = inclusion{}
		in = c.includedFrom(name)
		c.inclusions[name] = in
	}
	return in
}

func (c *Config) includedFrom(name string) inclusion {
	if f, ok := c.external(name); ok {
		return inclusion{file: f, known: true}
	}
	bases, resolved := c.resolve(c.value(c.top(name), "extends"))
	if !resolved {
		return inclusion{}
	}
	for _, base := range extends(bases.node) {
		if len(c.defs[base]) == 0 {
			return inclusion{}
		}
		if in := c.included(base); !in.known || in.file != "" {
			return in
		}
	}
	return inclusion{known: true}
}

func (c *Config) external(name string) (string, bool) {
	i := slices.IndexFunc(c.defs[name], func(f string) bool { return !c.own(f) })
	if i < 0 {
		return "", false
	}
	return c.defs[name][i], true
}

func (c *Config) overrides(node *yaml.Node, mine bool) []string {
	var keys []string
	c.walk(node, mine, func(k string) {
		if slices.Contains(overridingKeys, k) && !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	})
	slices.Sort(keys)
	return keys
}

func (c *Config) walk(node *yaml.Node, mine bool, yield func(string)) {
	node = yamldoc.Resolve(node)
	if node.Kind == yaml.SequenceNode {
		for _, n := range node.Content {
			c.walk(n, mine, yield)
		}
		return
	}
	yamldoc.Pairs(node, func(k, v *yaml.Node) {
		m := mine
		if f, ok := c.files[k]; ok {
			m = c.own(f)
		}
		if m {
			yield(k.Value)
		}
		c.walk(v, m, yield)
	})
}
