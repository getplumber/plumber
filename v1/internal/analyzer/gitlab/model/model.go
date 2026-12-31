// Package model parses GitLab CI files and the settings of a GitLab project.
package model

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

type Config struct {
	Variables map[string]Variable `json:"variables,omitempty"`
	Includes  []IncludeEntry      `json:"includes"`
	Workflow  Workflow            `json:"workflow,omitzero"`
	Jobs      []Job               `json:"jobs"`

	Plumber ConfigFacts `json:"-"`

	root    *yaml.Node
	keys    map[string]int
	files   map[*yaml.Node]string
	defs    map[string][]string
	origins map[string]Origin

	inclusions map[string]inclusion
	mappings   map[*yaml.Node]map[string]*yaml.Node
	inherited  map[*yaml.Node]map[string]bool

	read     yamldoc.Copies
	reported map[Problem]bool
}

type Workflow struct {
	Rules []Rule `json:"rules,omitempty"`
}

type Job struct {
	Name         string              `json:"name"`
	Image        *Image              `json:"image,omitempty"`
	Services     []Image             `json:"services,omitempty"`
	Caches       []Cache             `json:"cache,omitempty"`
	Variables    map[string]Variable `json:"variables,omitempty"`
	Tags         []Keyword           `json:"tags,omitempty"`
	AllowFailure *Keyword            `json:"allow_failure,omitempty"`
	When         *Keyword            `json:"when,omitempty"`
	Rules        []Rule              `json:"rules,omitempty"`
	Only         []string            `json:"only,omitempty"`
	Except       []string            `json:"except,omitempty"`
	Environment  string              `json:"environment,omitempty"`

	Plumber JobFacts `json:"-"`
}

type Source struct {
	File   string
	Own    bool
	Origin Origin

	root   *yaml.Node
	spec   *yaml.Node
	loops  []yamldoc.Problem
	copied yamldoc.Copies
	err    error
}

func Decode(file string, data []byte) Source {
	src := root(data)
	src.File = file
	return src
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
	Name string `json:"name"`

	Plumber ImageFacts `json:"-"`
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
	if err != nil || c.root == nil || c.Plumber.Unread != nil {
		return c, err
	}
	c.globals()
	c.eachJob(func(key *yaml.Node) {
		c.Jobs = append(c.Jobs, c.job(key))
	})
	c.Plumber.HiddenJobs = c.redefinedHiddenJobs()
	return c, nil
}

func (c *Config) globals() {
	c.Plumber.DefaultImage = c.defaultImage()
	c.Variables = c.variables(c.top("variables"))
	c.Workflow = Workflow{Rules: c.rules(c.value(c.top("workflow"), "rules"))}
}

func merge(main Source, includes []Source) (*Config, error) {
	if main.err != nil && !errors.Is(main.err, yamldoc.ErrTooManyCopies) {
		return nil, fmt.Errorf("parse %s: %w", main.File, main.err)
	}
	c := &Config{
		Includes: []IncludeEntry{}, Jobs: []Job{}, Plumber: ConfigFacts{Path: main.File, ProjectFiles: []string{main.File}},
		keys: map[string]int{}, files: map[*yaml.Node]string{}, defs: map[string][]string{}, origins: map[string]Origin{},
		inclusions: map[string]inclusion{}, mappings: map[*yaml.Node]map[string]*yaml.Node{}, inherited: map[*yaml.Node]map[string]bool{},
	}
	external := slices.DeleteFunc(slices.Clone(includes), func(s Source) bool { return s.Own })
	own := slices.DeleteFunc(slices.Clone(includes), func(s Source) bool { return !s.Own })
	var copied yamldoc.Copies
	for _, src := range slices.Concat(external, own, []Source{main}) {
		copied = copied.Plus(src.copied)
		if src.Own && !slices.Contains(c.Plumber.ProjectFiles, src.File) {
			c.Plumber.ProjectFiles = append(c.Plumber.ProjectFiles, src.File)
		}
		if !src.Own && src.File != main.File {
			c.origins[src.File] = src.Origin
		}
		for _, p := range src.loops {
			c.report(Problem{File: src.File, Problem: p})
		}
		switch {
		case errors.Is(src.err, yamldoc.ErrTooManyCopies):
			c.refuse(src.File, 0, src.err.Error())
			return c, nil
		case copied.TooMany():
			c.refuse(src.File, 0, tooManyFileCopies)
			return c, nil
		case src.err != nil:
			c.report(Problem{File: src.File, Message: src.err.Error()})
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

func root(data []byte) Source {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var docs []*yaml.Node
	var src Source
	for len(docs) < 2 {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Source{err: err}
		}
		copied, loops, err := yamldoc.CheckAliases(&doc)
		if err != nil {
			return Source{err: err}
		}
		src.copied, src.loops = src.copied.Plus(copied), append(src.loops, loops...)
		docs = append(docs, yamldoc.Resolve(doc.Content[0]))
	}
	switch {
	case len(docs) == 0:
	case len(docs) == 2 && yamldoc.Value(docs[0], "spec") != nil:
		src.root, src.spec = docs[1], yamldoc.Value(docs[0], "spec")
	default:
		src.root = docs[0]
	}
	return src
}

func (c *Config) top(name string) ref {
	i, ok := c.keys[name]
	if !ok || yamldoc.IsNull(c.root.Content[i+1]) {
		return ref{file: c.Plumber.Path}
	}
	v := c.root.Content[i+1]
	return ref{v, c.files[v]}
}

func (c *Config) value(r ref, key string) ref {
	if r.node == nil {
		return ref{file: r.file}
	}
	v := c.mapping(r.node)[key]
	if f, ok := c.files[v]; ok {
		return ref{v, f}
	}
	return ref{v, r.file}
}

func (c *Config) mapping(node *yaml.Node) map[string]*yaml.Node {
	values, ok := c.mappings[node]
	if !ok {
		values = map[string]*yaml.Node{}
		yamldoc.Pairs(node, func(k, v *yaml.Node) {
			if !yamldoc.IsNull(v) {
				values[k.Value] = v
			}
		})
		c.mappings[node] = values
	}
	return values
}

func (c *Config) defaultImage() *Image {
	if img, _ := c.image(c.value(c.top("default"), "image")); img != nil {
		return img
	}
	img, _ := c.image(c.top("image"))
	return img
}

func (j Job) hasImage() bool {
	return j.Image != nil && j.Image.Name != ""
}

func (c *Config) JobImage(job Job) *Image {
	if job.hasImage() {
		return job.Image
	}
	if c.takesDefaultImage(job) {
		return cmp.Or(job.Plumber.InheritedImage, c.Plumber.DefaultImage)
	}
	return nil
}

func (c *Config) takesDefaultImage(job Job) bool {
	return job.Plumber.InheritDefaultImage && !job.Plumber.Unresolved && c.Plumber.DefaultImage != nil && c.Plumber.DefaultImage.Name != ""
}

const maxJobName = 255

func (c *Config) eachJob(yield func(key *yaml.Node)) {
	for i := 0; i < len(c.root.Content); i += 2 {
		key, node := c.root.Content[i], c.root.Content[i+1]
		switch {
		case c.Plumber.Unread != nil:
			return
		case slices.Contains(globalKeywords, key.Value) || strings.HasPrefix(key.Value, "."):
		case node.Kind != yaml.MappingNode:
			c.problem(ref{node, c.files[node]}, fmt.Sprintf("job %s is a mapping", key.Value))
		case utf8.RuneCountInString(key.Value) > maxJobName:
			c.problem(ref{key, c.files[key]}, "a job name has more than 255 characters")
		default:
			yield(key)
		}
	}
}

func (c *Config) job(key *yaml.Node) Job {
	j := Job{Name: key.Value, Plumber: JobFacts{File: c.files[key], Line: key.Line}}
	chain, gap := c.chain(key.Value)
	j.Plumber.Keywords = c.keywords(chain)
	for _, r := range slices.Backward(chain) {
		vars := c.variables(c.value(r, "variables"))
		if len(vars) > 0 && j.Variables == nil {
			j.Variables = map[string]Variable{}
		}
		maps.Copy(j.Variables, vars)
	}
	j.Image, j.Plumber.Unresolved = c.chainImage(chain, gap < 0)
	j.Plumber.Functions = c.functions(chain)
	j.Plumber.Trigger = c.first(chain, "trigger").node != nil
	inherit := c.first(chain, "inherit").node
	j.Plumber.InheritDefaultImage = c.inheritsDefault(inherit, "image")
	j.Plumber.GlobalVariables = c.inheritance(inherit, "variables")
	j.Plumber.Scripts = c.scripts(chain, inherit)
	j.Services = c.services(c.keyword(chain, inherit, "services"))
	if !j.Plumber.Trigger {
		j.Caches = c.caches(chain, inherit)
	}
	o, overrides := c.origin(key)
	j.Plumber.Origin, j.Plumber.Include, j.Plumber.Project, j.Plumber.Overrides = o.Kind, o.Location, o.Project, overrides
	_, j.Plumber.InInclude = c.external(key.Value)
	j.AllowFailure = c.setting(c.first(chain, "allow_failure"))
	j.When = c.setting(c.first(chain, "when"))
	rules := c.first(chain, "rules")
	j.Plumber.RuleWhens, j.Plumber.OwnRules = c.ruleWhens(rules), c.own(rules.file)
	j.Rules, j.Only = c.rules(rules), c.stringList(c.first(chain, "only"))
	j.Except, j.Environment = c.stringList(c.first(chain, "except")), c.environment(chain)
	j.Tags, j.Plumber.UnresolvedTags = c.tags(chain, gap, inherit)
	j.Plumber.Reports, j.Plumber.Matrix = c.reports(chain), c.matrix(chain)
	for _, t := range j.Tags {
		n := len(j.Plumber.Matrix)
		c.charge(t.File, t.Line, yamldoc.Copies{Values: n, Text: n * len(t.Value)})
	}
	return j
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
	if !c.inheritsDefault(inherit, key) {
		return ref{}
	}
	if v := c.value(c.top("default"), key); v.node != nil {
		return v
	}
	return c.top(key)
}

const (
	maxJobValues = 500000
	maxJobText   = 20 << 20
)

const tooManyValues = "the jobs have more than 500000 values or 20 MB of text once extends, references and variables are followed"

const tooManyFileCopies = "the CI files copy more than 200000 values or 10 MB of text through aliases and inputs"

const maxItems = 10000

const tooManyItems = "a list has more than 10000 items once its references are followed"

func (c *Config) spend(file string, line, text int) bool {
	return c.charge(file, line, yamldoc.Copies{Values: 1, Text: text})
}

func (c *Config) charge(file string, line int, copies yamldoc.Copies) bool {
	c.read = c.read.Plus(copies)
	if c.read.Over(yamldoc.Copies{Values: maxJobValues, Text: maxJobText}) {
		c.refuse(file, line, tooManyValues)
	}
	return c.Plumber.Unread == nil
}

func (c *Config) refuse(file string, line int, message string) {
	if c.Plumber.Unread == nil {
		c.Plumber.Unread = &Problem{File: file, Line: line, Message: message}
	}
}

func (c *Config) items(r ref, yield func(ref)) (whole bool) {
	left := maxItems
	return c.each(r, 0, &left, yield)
}

func (c *Config) each(r ref, depth int, left *int, yield func(ref)) (whole bool) {
	if r.node == nil {
		return true
	}
	*left--
	if *left < 0 {
		c.refuse(r.file, r.node.Line, tooManyItems)
	}
	found, resolved := c.resolve(r)
	read := yamldoc.Copies{Values: 1}
	if resolved {
		read.Text = len(found.node.Value)
		if found.node.Kind == yaml.MappingNode {
			read.Values += len(found.node.Content)
		}
	}
	switch {
	case !c.charge(r.file, r.node.Line, read), !resolved, depth > maxReferences:
		return false
	case found.node.Kind == yaml.SequenceNode:
		whole = true
		for _, n := range found.node.Content {
			whole = c.each(ref{yamldoc.Resolve(n), found.file}, depth+1, left, yield) && whole
		}
		return whole
	}
	yield(found)
	return true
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
		if !c.spend(r.file, r.node.Line, 0) {
			return nil, 0
		}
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

func (c *Config) inheritsDefault(inherit *yaml.Node, key string) bool {
	return c.inheritance(inherit, "default").Includes(key)
}

func (c *Config) inheritance(inherit *yaml.Node, section string) Inheritance {
	s := c.value(ref{node: inherit}, section).node
	switch {
	case s == nil:
		return Inheritance{}
	case s.Kind == yaml.SequenceNode:
		return Inheritance{Partial: true, Names: c.inheritedNames(s)}
	}
	quoted := s.Style&(yaml.SingleQuotedStyle|yaml.DoubleQuotedStyle) != 0
	return Inheritance{Partial: !quoted && slices.Contains(yaml11False, s.Value)}
}

func (c *Config) inheritedNames(list *yaml.Node) map[string]bool {
	names, ok := c.inherited[list]
	if !ok {
		names = map[string]bool{}
		for _, n := range list.Content {
			names[yamldoc.Resolve(n).Value] = true
		}
		c.inherited[list] = names
	}
	return names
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
	c.spend(r.file, r.node.Line, len(r.node.Value))
	return &Image{Name: r.node.Value, Plumber: ImageFacts{File: r.file, Line: r.node.Line}}, true
}

const maxReferences = 10

func (c *Config) resolve(r ref) (ref, bool) {
	for range maxReferences {
		if r.node == nil || r.node.Tag != "!reference" || r.node.Kind != yaml.SequenceNode {
			return r, true
		}
		target := ref{c.root, c.Plumber.Path}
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
	c.report(Problem{File: r.file, Line: r.node.Line, Message: msg})
}

func (c *Config) report(p Problem) {
	if c.reported == nil {
		c.reported = map[Problem]bool{}
	}
	if !c.reported[p] {
		c.reported[p] = true
		c.Plumber.Problems = append(c.Plumber.Problems, p)
	}
}
