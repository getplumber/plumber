package model

import (
	"maps"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

const maxMatrixJobs = 200

type Runs struct {
	Project  string
	Tags     []Keyword
	Keywords []string
	Reports  []string
	Matrix   []map[string]string
}

func (c *Config) Runs(name string) Runs {
	r := c.runs(name)
	if c.located == nil {
		return r
	}
	l := c.located.runs(name)
	r.Project = l.Project
	file, line := c.located.where(name)
	for i, t := range r.Tags {
		r.Tags[i].File, r.Tags[i].Line = file, line
		if k := slices.IndexFunc(l.Tags, func(m Keyword) bool { return m.Value == t.Value }); k >= 0 {
			r.Tags[i].File, r.Tags[i].Line = l.Tags[k].File, l.Tags[k].Line
		}
	}
	return r
}

func (c *Config) where(name string) (file string, line int) {
	i, ok := c.keys[name]
	if !ok {
		return c.Path, 0
	}
	key := c.root.Content[i]
	return c.files[key], key.Line
}

func (c *Config) runs(name string) Runs {
	i, ok := c.keys[name]
	if !ok {
		return Runs{}
	}
	chain, _ := c.chain(name, nil)
	o, _ := c.origin(c.root.Content[i])
	return Runs{
		Project:  o.Project,
		Tags:     c.tags(chain, inheritOf(chain)),
		Keywords: keywords(chain),
		Reports:  c.reports(chain),
		Matrix:   c.matrix(chain),
	}
}

func (c *Config) tags(chain []ref, inherit *yaml.Node) []Keyword {
	r := c.first(chain, "tags")
	if r.node == nil && inheritsDefault(inherit, "tags") {
		r = c.value(c.top("default"), "tags")
	}
	var out []Keyword
	c.items(r, 0, func(t ref) {
		if t.node.Kind != yaml.ScalarNode || yamldoc.IsNull(t.node) {
			return
		}
		v := strings.TrimSpace(t.node.Value)
		if v != "" && !slices.ContainsFunc(out, func(k Keyword) bool { return k.Value == v }) {
			out = append(out, Keyword{Value: v, File: t.file, Line: t.node.Line})
		}
	})
	return out
}

func keywords(chain []ref) []string {
	var out []string
	for _, r := range chain {
		yamldoc.Pairs(r.node, func(k, _ *yaml.Node) {
			out = append(out, k.Value)
		})
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (c *Config) reports(chain []ref) []string {
	var out []string
	for _, r := range chain {
		artifacts, ok := c.resolve(c.value(r, "artifacts"))
		if !ok {
			continue
		}
		reports, ok := c.resolve(c.value(artifacts, "reports"))
		if !ok || reports.node == nil {
			continue
		}
		yamldoc.Pairs(reports.node, func(k, _ *yaml.Node) {
			out = append(out, k.Value)
		})
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (c *Config) matrix(chain []ref) []map[string]string {
	parallel, ok := c.resolve(c.first(chain, "parallel"))
	if !ok {
		return nil
	}
	entries, ok := c.resolve(c.value(parallel, "matrix"))
	if !ok || entries.node == nil || entries.node.Kind != yaml.SequenceNode {
		return nil
	}
	var out []map[string]string
	for _, e := range entries.node.Content {
		e = yamldoc.Resolve(e)
		if e.Kind != yaml.MappingNode {
			continue
		}
		jobs := []map[string]string{{}}
		vars := map[string][]string{}
		yamldoc.Pairs(e, func(k, v *yaml.Node) {
			vars[k.Value] = scalarValues(v)
		})
		for _, name := range slices.Sorted(maps.Keys(vars)) {
			values := vars[name]
			if len(values) == 0 {
				continue
			}
			if len(out)+len(jobs)*len(values) > maxMatrixJobs {
				return nil
			}
			next := make([]map[string]string, 0, len(jobs)*len(values))
			for _, j := range jobs {
				for _, v := range values {
					combo := maps.Clone(j)
					combo[name] = v
					next = append(next, combo)
				}
			}
			jobs = next
		}
		out = append(out, jobs...)
	}
	return out
}

func scalarValues(n *yaml.Node) []string {
	n = yamldoc.Resolve(n)
	if n.Kind == yaml.ScalarNode && !yamldoc.IsNull(n) {
		return []string{n.Value}
	}
	if n.Kind != yaml.SequenceNode {
		return nil
	}
	var out []string
	for _, item := range n.Content {
		out = append(out, scalarValues(item)...)
	}
	return out
}
