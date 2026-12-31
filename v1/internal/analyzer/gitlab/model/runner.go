package model

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

const maxMatrixJobs = 200

func (c *Config) tags(chain []ref, gap int, inherit *yaml.Node) (out []Keyword, unresolved bool) {
	at := slices.IndexFunc(chain, func(r ref) bool { return c.value(r, "tags").node != nil })
	unresolved = gap >= 0 && (at < 0 || at >= gap)
	var r ref
	switch {
	case at >= 0:
		r = c.value(chain[at], "tags")
	case c.inheritsDefault(inherit, "tags"):
		r = c.value(c.top("default"), "tags")
	}
	seen := map[string]bool{}
	whole := c.items(r, func(t ref) {
		if t.node.Kind != yaml.ScalarNode || yamldoc.IsNull(t.node) {
			return
		}
		v := strings.TrimSpace(t.node.Value)
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, Keyword{Value: v, File: t.file, Line: t.node.Line})
		}
	})
	return out, unresolved || !whole
}

func (c *Config) keywords(chain []ref) []string {
	var out []string
	for _, r := range chain {
		yamldoc.Pairs(r.node, func(k, _ *yaml.Node) {
			if c.spend(r.file, k.Line, 0) {
				out = append(out, k.Value)
			}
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
			if c.spend(reports.file, k.Line, 0) {
				out = append(out, k.Value)
			}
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
	c.items(entries, func(entry ref) {
		if len(out) > maxMatrixJobs || entry.node.Kind != yaml.MappingNode {
			return
		}
		out = append(out, c.combinations(entry)...)
	})
	if len(out) > maxMatrixJobs {
		return nil
	}
	return out
}

func (c *Config) combinations(entry ref) []map[string]string {
	vars := map[string][]string{}
	yamldoc.Pairs(entry.node, func(k, values *yaml.Node) {
		c.items(ref{values, cmp.Or(c.files[values], entry.file)}, func(v ref) {
			if v.node.Kind == yaml.ScalarNode && !yamldoc.IsNull(v.node) {
				vars[k.Value] = append(vars[k.Value], v.node.Value)
			}
		})
	})
	jobs := []map[string]string{{}}
	for _, name := range slices.Sorted(maps.Keys(vars)) {
		next := make([]map[string]string, 0, len(jobs))
		for _, j := range jobs {
			for _, v := range vars[name] {
				if len(next) > maxMatrixJobs {
					return next
				}
				copied := yamldoc.Copies{Values: len(j) + 1, Text: len(v)}
				for _, set := range j {
					copied.Text += len(set)
				}
				if !c.charge(entry.file, entry.node.Line, copied) {
					return nil
				}
				combo := maps.Clone(j)
				combo[name] = v
				next = append(next, combo)
			}
		}
		jobs = next
	}
	return jobs
}
