package model

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

type Config struct {
	Path         string              `json:"path"`
	ProjectFiles []string            `json:"project_files"`
	Default      *Image              `json:"default,omitempty"`
	Variables    map[string]Variable `json:"variables,omitempty"`
	Includes     []Included          `json:"includes"`
	Jobs         []Job               `json:"jobs"`
	Problems     []Problem           `json:"-"`

	root    *yaml.Node
	keys    map[string]int
	files   map[*yaml.Node]string
	defs    map[string][]string
	origins map[string]Origin

	left    int
	reached []string
}

type Job struct {
	Name                string              `json:"name"`
	File                string              `json:"file"`
	Line                int                 `json:"line"`
	Image               *Image              `json:"image,omitempty"`
	InheritDefaultImage bool                `json:"inherit_default_image"`
	Trigger             bool                `json:"trigger,omitempty"`
	Unresolved          bool                `json:"unresolved,omitempty"`
	Functions           []Function          `json:"functions,omitempty"`
	Variables           map[string]Variable `json:"variables,omitempty"`
	Scripts             []Script            `json:"scripts,omitempty"`
	Services            []Image             `json:"services,omitempty"`
	Origin              string              `json:"origin"`
	Include             string              `json:"include,omitempty"`
	Overrides           []string            `json:"overrides,omitempty"`
	InInclude           bool                `json:"in_include,omitempty"`
	AllowFailure        *Keyword            `json:"allow_failure,omitempty"`
	When                *Keyword            `json:"when,omitempty"`
	Rules               []Keyword           `json:"rules,omitempty"`
	OwnRules            bool                `json:"own_rules,omitempty"`
	Project             string              `json:"-"`
	Tags                []Keyword           `json:"-"`
	UnresolvedTags      bool                `json:"-"`
	Keywords            []string            `json:"-"`
	Reports             []string            `json:"-"`
	Matrix              []map[string]string `json:"-"`
	Only                []string            `json:"-"`
	Conditions          []Condition         `json:"-"`
}

type Source struct {
	File   string
	Own    bool
	Origin Origin

	root *yaml.Node
	spec *yaml.Node
	err  error
}

func Decode(file string, data []byte) Source {
	root, spec, err := root(data)
	return Source{File: file, root: root, spec: spec, err: err}
}

type Problem struct {
	yamldoc.Problem

	File string
}

func (p Problem) String() string {
	if p.Line == 0 {
		return p.File + ": " + p.Message
	}
	return p.File + ": " + p.Problem.String()
}

type Image struct {
	Ref  string `json:"ref"`
	File string `json:"file"`
	Line int    `json:"line"`
}

type ref struct {
	node *yaml.Node
	file string
}

var globalKeywords = []string{
	afterScript, beforeScript, "cache", "default", "image", "include",
	"services", "spec", "stages", "variables", "workflow",
}

func Build(main Source, includes []Source) (*Config, error) {
	c, err := merge(main, includes)
	if err != nil || c.root == nil {
		return c, err
	}
	c.globals()
	c.eachJob(func(key *yaml.Node) {
		c.Jobs = append(c.Jobs, c.job(key))
	})
	return c, nil
}

func (c *Config) globals() {
	c.Default = c.defaultImage()
	c.Variables = c.variables(c.top("variables"))
}

func merge(main Source, includes []Source) (*Config, error) {
	if main.err != nil {
		return nil, fmt.Errorf("parse %s: %w", main.File, main.err)
	}
	c := &Config{
		Path: main.File, ProjectFiles: []string{main.File}, Includes: []Included{}, Jobs: []Job{},
		keys: map[string]int{}, files: map[*yaml.Node]string{}, defs: map[string][]string{}, origins: map[string]Origin{}, left: maxConfigItems,
	}
	external := slices.DeleteFunc(slices.Clone(includes), func(s Source) bool { return s.Own })
	own := slices.DeleteFunc(slices.Clone(includes), func(s Source) bool { return !s.Own })
	for _, src := range slices.Concat(external, own, []Source{main}) {
		if src.Own && !slices.Contains(c.ProjectFiles, src.File) {
			c.ProjectFiles = append(c.ProjectFiles, src.File)
		}
		if !src.Own && src.File != main.File {
			c.origins[src.File] = src.Origin
		}
		switch {
		case src.err != nil:
			c.Problems = append(c.Problems, Problem{File: src.File, Message: src.err.Error()})
		case src.root == nil:
		case src.root.Kind != yaml.MappingNode:
			c.problem(ref{src.root, src.File}, "a CI configuration is a mapping")
		default:
			c.add(src.root, src.File)
		}
	}
	return c, nil
}

func (c *Config) add(doc *yaml.Node, file string) {
	if c.root == nil {
		c.root = &yaml.Node{Kind: yaml.MappingNode, Tag: doc.Tag, Line: doc.Line, Column: doc.Column}
	}
	yamldoc.Pairs(doc, func(k, v *yaml.Node) {
		c.files[k], c.files[v] = file, file
		if !slices.Contains(c.defs[k.Value], file) {
			c.defs[k.Value] = append(c.defs[k.Value], file)
		}
		i, ok := c.keys[k.Value]
		if !ok {
			c.keys[k.Value] = len(c.root.Content)
			c.root.Content = append(c.root.Content, k, v)
			return
		}
		c.root.Content[i], c.root.Content[i+1] = k, c.deepMerge(c.root.Content[i+1], v, file)
	})
}

func (c *Config) deepMerge(base, over *yaml.Node, file string) *yaml.Node {
	if base.Kind != yaml.MappingNode || over.Kind != yaml.MappingNode {
		return over
	}
	out := &yaml.Node{Kind: yaml.MappingNode, Tag: over.Tag, Line: over.Line, Column: over.Column}
	c.files[out] = file
	baseFile := c.files[base]
	at := map[string]int{}
	yamldoc.Pairs(base, func(k, v *yaml.Node) {
		for _, n := range []*yaml.Node{k, v} {
			if _, ok := c.files[n]; !ok {
				c.files[n] = baseFile
			}
		}
		at[k.Value] = len(out.Content)
		out.Content = append(out.Content, k, v)
	})
	yamldoc.Pairs(over, func(k, v *yaml.Node) {
		c.files[k], c.files[v] = file, file
		i, ok := at[k.Value]
		if !ok {
			out.Content = append(out.Content, k, v)
			return
		}
		out.Content[i], out.Content[i+1] = k, c.deepMerge(out.Content[i+1], v, file)
	})
	return out
}

func root(data []byte) (node, spec *yaml.Node, err error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var docs []*yaml.Node
	for len(docs) < 2 {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, err
		}
		docs = append(docs, yamldoc.Resolve(doc.Content[0]))
	}
	switch {
	case len(docs) == 0:
		return nil, nil, nil
	case len(docs) == 2 && yamldoc.Value(docs[0], "spec") != nil:
		return docs[1], yamldoc.Value(docs[0], "spec"), nil
	default:
		return docs[0], nil, nil
	}
}

func (c *Config) top(name string) ref {
	i, ok := c.keys[name]
	if !ok || yamldoc.IsNull(c.root.Content[i+1]) {
		return ref{file: c.Path}
	}
	v := c.root.Content[i+1]
	return ref{v, c.files[v]}
}

func (c *Config) value(r ref, key string) ref {
	if r.node == nil {
		return ref{file: r.file}
	}
	v := yamldoc.Value(r.node, key)
	if f, ok := c.files[v]; ok {
		return ref{v, f}
	}
	return ref{v, r.file}
}

func (c *Config) defaultImage() *Image {
	if img, _ := c.image(c.value(c.top("default"), "image")); img != nil {
		return img
	}
	img, _ := c.image(c.top("image"))
	return img
}

func (c *Config) JobImage(job Job) *Image {
	if job.Image != nil && job.Image.Ref != "" {
		return job.Image
	}
	if job.InheritDefaultImage && !job.Unresolved && c.Default != nil && c.Default.Ref != "" {
		return c.Default
	}
	return nil
}

func (c *Config) eachJob(yield func(key *yaml.Node)) {
	for i := 0; i < len(c.root.Content); i += 2 {
		key, node := c.root.Content[i], c.root.Content[i+1]
		switch {
		case slices.Contains(globalKeywords, key.Value) || strings.HasPrefix(key.Value, "."):
		case node.Kind != yaml.MappingNode:
			c.problem(ref{node, c.files[node]}, fmt.Sprintf("job %s is a mapping", key.Value))
		default:
			yield(key)
		}
	}
}

func (c *Config) job(key *yaml.Node) Job {
	j := Job{Name: key.Value, File: c.files[key], Line: key.Line}
	chain, gap := c.chain(key.Value)
	for _, r := range slices.Backward(chain) {
		vars := c.variables(c.value(r, "variables"))
		if len(vars) > 0 && j.Variables == nil {
			j.Variables = map[string]Variable{}
		}
		maps.Copy(j.Variables, vars)
	}
	j.Image, j.Unresolved = c.chainImage(chain, gap < 0)
	j.Functions = c.functions(chain)
	j.Trigger = slices.ContainsFunc(chain, func(r ref) bool { return yamldoc.Value(r.node, "trigger") != nil })
	inherit := inheritOf(chain)
	j.InheritDefaultImage = inheritsDefault(inherit, "image")
	j.Scripts = c.scripts(chain, inherit)
	j.Services = c.services(c.keyword(chain, inherit, "services"))
	o, overrides := c.origin(key)
	j.Origin, j.Include, j.Project, j.Overrides = o.Kind, o.Location, o.Project, overrides
	_, j.InInclude = c.external(key.Value)
	j.AllowFailure = c.setting(c.first(chain, "allow_failure"))
	j.When = c.setting(c.first(chain, "when"))
	rules := c.first(chain, "rules")
	j.Rules, j.OwnRules = c.rules(rules), c.own(rules.file)
	j.Conditions, j.Only = c.conditions(rules), c.only(c.first(chain, "only"))
	j.Tags, j.UnresolvedTags = c.tags(chain, gap, inherit)
	j.Keywords, j.Reports, j.Matrix = keywords(chain), c.reports(chain), c.matrix(chain)
	return j
}

func inheritOf(chain []ref) *yaml.Node {
	if i := slices.IndexFunc(chain, func(r ref) bool { return yamldoc.Value(r.node, "inherit") != nil }); i >= 0 {
		return yamldoc.Value(chain[i].node, "inherit")
	}
	return nil
}

func (c *Config) first(chain []ref, key string) ref {
	for _, r := range chain {
		if v := c.value(r, key); v.node != nil {
			return v
		}
	}
	return ref{}
}

func (c *Config) keyword(chain []ref, inherit *yaml.Node, key string) ref {
	if v := c.first(chain, key); v.node != nil {
		return v
	}
	if !inheritsDefault(inherit, key) {
		return ref{}
	}
	if v := c.value(c.top("default"), key); v.node != nil {
		return v
	}
	return c.top(key)
}

const (
	maxItems       = 10000
	maxConfigItems = 200000
)

const (
	tooManyConfigItems = "the configuration has more than 200000 list items once its aliases and references are followed, so the lists after this one aren't read"
	tooManyItems       = "a list has more than 10000 items once its aliases and references are followed, so the rest isn't read"
)

type reading struct {
	left    int
	partial bool
}

func (c *Config) items(r ref, yield func(ref)) (whole bool) {
	rd := &reading{left: maxItems}
	c.each(r, 0, rd, yield)
	c.overrun(r, rd.left)
	return !rd.partial
}

func (c *Config) each(r ref, depth int, rd *reading, yield func(ref)) {
	if r.node == nil {
		return
	}
	rd.left--
	c.left--
	if c.over(rd.left) {
		rd.partial = true
		return
	}
	r, resolved := c.resolve(r)
	switch {
	case !resolved || depth > maxReferences:
		rd.partial = true
	case r.node.Kind == yaml.SequenceNode:
		for _, n := range r.node.Content {
			if c.over(rd.left) {
				return
			}
			c.each(ref{yamldoc.Resolve(n), r.file}, depth+1, rd, yield)
		}
	default:
		yield(r)
	}
}

func (c *Config) over(left int) bool { return left < 0 || c.left < 0 }

func (c *Config) overrun(r ref, left int) {
	switch {
	case c.left < 0 && !slices.Contains(c.reached, tooManyConfigItems):
		c.reached = append(c.reached, tooManyConfigItems)
		c.problem(r, tooManyConfigItems)
	case left < 0:
		if !slices.Contains(c.reached, tooManyItems) {
			c.reached = append(c.reached, tooManyItems)
		}
		c.problem(r, tooManyItems)
	}
}

func (c *Config) services(r ref) []Image {
	var out []Image
	c.items(r, func(r ref) {
		if img, _ := c.image(r); img != nil {
			out = append(out, *img)
		}
	})
	return out
}

func (c *Config) chainImage(chain []ref, complete bool) (img *Image, unresolved bool) {
	unresolved = !complete
	for _, r := range chain {
		img, resolved := c.image(c.value(r, "image"))
		if img != nil || !resolved {
			return img, unresolved || !resolved
		}
	}
	return nil, unresolved
}

const maxExtends = 11

type visit struct {
	name  string
	depth int
}

func (c *Config) chain(name string) (refs []ref, gap int) {
	return c.bases(name, nil, map[visit]bool{})
}

func (c *Config) bases(name string, seen []string, read map[visit]bool) (refs []ref, gap int) {
	r := c.top(name)
	if r.node == nil || r.node.Kind != yaml.MappingNode || slices.Contains(seen, name) || len(seen) > maxExtends {
		return nil, 0
	}
	v := visit{name, len(seen)}
	if read[v] {
		return nil, -1
	}
	read[v] = true
	seen = append(seen, name)
	bases, resolved := c.resolve(c.value(r, "extends"))
	refs, gap = []ref{r}, -1
	if !resolved {
		gap = len(refs)
	}
	for _, base := range slices.Backward(extends(bases.node)) {
		more, at := c.bases(base, seen, read)
		if gap < 0 && at >= 0 {
			gap = len(refs) + at
		}
		refs = append(refs, more...)
	}
	return refs, gap
}

func extends(node *yaml.Node) []string {
	switch {
	case node == nil:
		return nil
	case node.Kind == yaml.ScalarNode:
		return []string{node.Value}
	}
	var names []string
	for _, n := range node.Content {
		if n = yamldoc.Resolve(n); n.Kind == yaml.ScalarNode {
			names = append(names, n.Value)
		}
	}
	return names
}

var yaml11False = []string{"false", "False", "FALSE", "no", "No", "NO", "off", "Off", "OFF"}

func inheritsDefault(inherit *yaml.Node, key string) bool {
	var d *yaml.Node
	if inherit != nil {
		d = yamldoc.Value(inherit, "default")
	}
	switch {
	case d == nil:
		return true
	case d.Kind == yaml.SequenceNode:
		return slices.ContainsFunc(d.Content, func(n *yaml.Node) bool { return yamldoc.Resolve(n).Value == key })
	default:
		return d.Style&(yaml.SingleQuotedStyle|yaml.DoubleQuotedStyle) != 0 || !slices.Contains(yaml11False, d.Value)
	}
}

func (c *Config) image(r ref) (img *Image, resolved bool) {
	r, resolved = c.resolve(r)
	if resolved && r.node != nil && r.node.Kind == yaml.MappingNode {
		r, resolved = c.resolve(c.value(r, "name"))
	}
	if r.node == nil || !resolved {
		return nil, resolved
	}
	if r.node.Kind != yaml.ScalarNode {
		c.problem(r, "an image is a string")
		return nil, true
	}
	return &Image{Ref: r.node.Value, File: r.file, Line: r.node.Line}, true
}

const maxReferences = 10

func (c *Config) resolve(r ref) (ref, bool) {
	for range maxReferences {
		if r.node == nil || r.node.Tag != "!reference" || r.node.Kind != yaml.SequenceNode {
			return r, true
		}
		target := ref{c.root, c.Path}
		for _, key := range r.node.Content {
			if name := yamldoc.Resolve(key).Value; target.node == c.root {
				target = c.top(name)
			} else {
				target = c.value(target, name)
			}
			if target.node == nil {
				return ref{}, false
			}
		}
		r = target
	}
	return ref{}, false
}

func (c *Config) problem(r ref, msg string) {
	if p := (Problem{File: r.file, Line: r.node.Line, Message: msg}); !slices.Contains(c.Problems, p) {
		c.Problems = append(c.Problems, p)
	}
}
