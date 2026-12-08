// Package model is the typed GitLab CI configuration, with the line of every
// node it keeps. It holds only what the controls rewritten so far read, named
// as GitLab's ci.json names it: the default image, and for each job its
// image, whether it inherits the default one and whether it is a trigger
// job.
//
// What one file can settle is expanded: YAML anchors and merge keys,
// `extends` and `!reference`. Includes and CI/CD variables are not, so a job
// that extends or references a job this file doesn't have is marked
// unresolved. A node whose shape the schema doesn't allow is left out with a
// Problem, never an error: parsing goes on (docs/project-structure.md,
// "Target layout").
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

// Config is one CI configuration file.
type Config struct {
	// Path is the file's path from the repository root.
	Path string `json:"path"`
	// Default is the image of `default: image:`, or of the deprecated
	// top-level `image:`; nil when there is neither.
	Default *Image `json:"default,omitempty"`
	// Jobs are in file order, without the hidden ones (a name that starts
	// with a dot), which never run.
	Jobs []Job `json:"jobs"`
	// Problems are the nodes left out because their shape is wrong.
	Problems []yamldoc.Problem `json:"-"`

	root *yaml.Node
}

// Job is one job of the file, after `extends`.
type Job struct {
	Name string `json:"name"`
	Line int    `json:"line"`
	// Image is the job's image, from `image: <name>` or
	// `image: {name: <name>}`, its own or the one of a job it extends; nil
	// when neither sets one.
	Image *Image `json:"image,omitempty"`
	// InheritDefaultImage is false when `inherit: default:` is false or a
	// list without `image`: the job then doesn't take the default image.
	InheritDefaultImage bool `json:"inherit_default_image"`
	// Trigger is true for a job with `trigger:`. It starts another pipeline
	// and runs no image.
	Trigger bool `json:"trigger,omitempty"`
	// Unresolved is true when the job extends or references a job this file
	// doesn't have (it comes from an include), so its image may be set
	// where the model can't see it.
	Unresolved bool `json:"unresolved,omitempty"`
}

// Image is an image reference as written, with its line.
type Image struct {
	Ref  string `json:"ref"`
	Line int    `json:"line"`
}

// globalKeywords are the top-level keys of ci.json that are not jobs.
var globalKeywords = []string{
	"after_script", "before_script", "cache", "default", "image", "include",
	"services", "spec", "stages", "variables", "workflow",
}

// Parse returns the configuration at path. A file whose first document is
// a `spec:` header is read from its second document. Only invalid YAML is
// an error.
func Parse(path string, data []byte) (*Config, error) {
	c := &Config{Path: path, Jobs: []Job{}}
	doc, ok, err := root(data)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if !ok {
		return c, nil // an empty file has no job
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

// root returns the root node of the configuration: the first document, or
// the second when the first is a `spec:` header. ok is false for an empty
// file.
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

// job returns the job named by key, read through its `extends` chain.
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

// maxExtends is how many levels of `extends` GitLab follows.
const maxExtends = 11

// chain returns the mappings a job is made of, the nearest first: the job
// itself, then the jobs it extends, the last one listed first, each with
// its own chain. A key is read from the first mapping that has it, which is
// how `extends` merges scalar keys. complete is false when a job of the
// chain is not in this file, is extended in a loop, or the chain is deeper
// than GitLab allows.
func (c *Config) chain(name string, seen []string) (nodes []*yaml.Node, complete bool) {
	node := yamldoc.Value(c.root, name)
	if node == nil || node.Kind != yaml.MappingNode || slices.Contains(seen, name) || len(seen) > maxExtends {
		return nil, false
	}
	seen = append(seen, name)
	nodes, complete = []*yaml.Node{node}, true
	bases, resolved := c.resolve(yamldoc.Value(node, "extends"))
	complete = complete && resolved
	for _, base := range slices.Backward(extends(bases)) {
		more, ok := c.chain(base, seen)
		nodes = append(nodes, more...)
		complete = complete && ok
	}
	return nodes, complete
}

// extends returns the names of `extends: <job>` or `extends: [<job>, ...]`.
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

// yaml11False are the plain scalars GitLab's YAML 1.1 parser (Ruby's Psych)
// reads as false. yaml.v3 follows YAML 1.2 and reads only false, so the
// model checks these itself.
var yaml11False = []string{"false", "False", "FALSE", "no", "No", "NO", "off", "Off", "OFF"}

// inheritsDefaultImage reads `inherit: {default: <bool or list of keywords>}`.
// A false written in any of GitLab's YAML 1.1 forms turns the default off. A
// quoted "false" is a string, not a boolean, and turns nothing off.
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

// image reads `image: <name>` or `image: {name: <name>}`. resolved is false
// when the image is a `!reference` this file can't follow.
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

// maxReferences is how many nested `!reference` tags GitLab follows.
const maxReferences = 10

// resolve returns the node a `!reference [<job>, <key>, ...]` tag names, and
// any other node as is. resolved is false when the path leads nowhere in
// this file.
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

// problem records a node left out, once: a job that several jobs extend is
// read once for each.
func (c *Config) problem(node *yaml.Node, msg string) {
	if p := (yamldoc.Problem{Line: node.Line, Message: msg}); !slices.Contains(c.Problems, p) {
		c.Problems = append(c.Problems, p)
	}
}
