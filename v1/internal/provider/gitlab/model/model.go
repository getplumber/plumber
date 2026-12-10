package model

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/provider/yamldoc"
)

type Config struct {
	Path     string            `json:"path"`
	Default  *Image            `json:"default,omitempty"`
	Jobs     []Job             `json:"jobs"`
	Problems []yamldoc.Problem `json:"-"`

	root *yaml.Node
}

type Job struct {
	Name                string `json:"name"`
	Line                int    `json:"line"`
	Image               *Image `json:"image,omitempty"`
	InheritDefaultImage bool   `json:"inherit_default_image"`
	Trigger             bool   `json:"trigger,omitempty"`
	Unresolved          bool   `json:"unresolved,omitempty"`
}

type Image struct {
	Ref  string `json:"ref"`
	Line int    `json:"line"`
}

var globalKeywords = []string{
	"after_script", "before_script", "cache", "default", "image", "include",
	"services", "spec", "stages", "variables", "workflow",
}

func Parse(path string, data []byte) (*Config, error) {
	c := &Config{Path: path, Jobs: []Job{}}
	doc, ok, err := root(data)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if !ok {
		return c, nil
	}
	if doc.Kind != yaml.MappingNode {
		c.problem(doc, "a CI configuration is a mapping")
		return c, nil
	}
	c.root = doc
	if d := yamldoc.Value(doc, "default"); d != nil {
		c.Default, _ = c.image(yamldoc.Value(d, "image"))
	}
	if c.Default == nil {
		c.Default, _ = c.image(yamldoc.Value(doc, "image"))
	}
	yamldoc.Pairs(doc, func(key, node *yaml.Node) {
		if slices.Contains(globalKeywords, key.Value) || strings.HasPrefix(key.Value, ".") {
			return
		}
		if node.Kind != yaml.MappingNode {
			c.problem(node, fmt.Sprintf("job %s is a mapping", key.Value))
			return
		}
		c.Jobs = append(c.Jobs, c.job(key))
	})
	return c, nil
}

func root(data []byte) (node *yaml.Node, ok bool, err error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var docs []*yaml.Node
	for len(docs) < 2 {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, false, err
		}
		docs = append(docs, yamldoc.Resolve(doc.Content[0]))
	}
	switch {
	case len(docs) == 0:
		return nil, false, nil
	case len(docs) == 2 && yamldoc.Value(docs[0], "spec") != nil:
		return docs[1], true, nil
	default:
		return docs[0], true, nil
	}
}

func (c *Config) job(key *yaml.Node) Job {
	j := Job{Name: key.Value, Line: key.Line, InheritDefaultImage: true}
	chain, complete := c.chain(key.Value, nil)
	j.Unresolved = !complete
	for _, node := range chain {
		img, resolved := c.image(yamldoc.Value(node, "image"))
		j.Unresolved = j.Unresolved || !resolved
		if img != nil || !resolved {
			j.Image = img
			break
		}
	}
	for _, node := range chain {
		if yamldoc.Value(node, "trigger") != nil {
			j.Trigger = true
			break
		}
	}
	for _, node := range chain {
		if inherit := yamldoc.Value(node, "inherit"); inherit != nil {
			j.InheritDefaultImage = inheritsDefaultImage(inherit)
			break
		}
	}
	return j
}

const maxExtends = 11

func (c *Config) chain(name string, seen []string) (nodes []*yaml.Node, complete bool) {
	node := yamldoc.Value(c.root, name)
	if node == nil || node.Kind != yaml.MappingNode || slices.Contains(seen, name) || len(seen) > maxExtends {
		return nil, false
	}
	seen = append(seen, name)
	bases, resolved := c.resolve(yamldoc.Value(node, "extends"))
	nodes, complete = []*yaml.Node{node}, resolved
	for _, base := range slices.Backward(extends(bases)) {
		more, ok := c.chain(base, seen)
		nodes = append(nodes, more...)
		complete = complete && ok
	}
	return nodes, complete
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

func inheritsDefaultImage(inherit *yaml.Node) bool {
	d := yamldoc.Value(inherit, "default")
	switch {
	case d == nil:
		return true
	case d.Kind == yaml.SequenceNode:
		return slices.ContainsFunc(d.Content, func(n *yaml.Node) bool { return yamldoc.Resolve(n).Value == "image" })
	default:
		return d.Style&(yaml.SingleQuotedStyle|yaml.DoubleQuotedStyle) != 0 || !slices.Contains(yaml11False, d.Value)
	}
}

func (c *Config) image(node *yaml.Node) (img *Image, resolved bool) {
	node, resolved = c.resolve(node)
	if resolved && node != nil && node.Kind == yaml.MappingNode {
		node, resolved = c.resolve(yamldoc.Value(node, "name"))
	}
	if node == nil || !resolved {
		return nil, resolved
	}
	if node.Kind != yaml.ScalarNode {
		c.problem(node, "an image is a string")
		return nil, true
	}
	return &Image{Ref: node.Value, Line: node.Line}, true
}

const maxReferences = 10

func (c *Config) resolve(node *yaml.Node) (target *yaml.Node, resolved bool) {
	for range maxReferences {
		if node == nil || node.Tag != "!reference" || node.Kind != yaml.SequenceNode {
			return node, true
		}
		target = c.root
		for _, key := range node.Content {
			if target = yamldoc.Value(target, yamldoc.Resolve(key).Value); target == nil {
				return nil, false
			}
		}
		node = target
	}
	return nil, false
}

func (c *Config) problem(node *yaml.Node, msg string) {
	if p := (yamldoc.Problem{Line: node.Line, Message: msg}); !slices.Contains(c.Problems, p) {
		c.Problems = append(c.Problems, p)
	}
}
