package model

import (
	"encoding/json"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

type Function struct {
	Step string `json:"step,omitempty"`
	Ref  string `json:"ref"`
	Kind string `json:"kind"`
	File string `json:"file"`
	Line int    `json:"line"`
}

func (c *Config) functions(chain []ref) []Function {
	for _, r := range chain {
		run, resolved := c.resolve(c.value(r, "run"))
		if !resolved {
			return nil
		}
		if run.node != nil {
			return c.steps(run)
		}
	}
	return nil
}

func (c *Config) steps(run ref) []Function {
	if run.node.Kind != yaml.SequenceNode {
		return nil
	}
	var out []Function
	for _, item := range run.node.Content {
		step, resolved := c.resolve(ref{item, run.file})
		if !resolved || step.node == nil || step.node.Kind != yaml.MappingNode {
			continue
		}
		fn := c.value(step, "func")
		if empty(fn.node) {
			fn = c.value(step, "step")
		}
		if fn, _ = c.resolve(fn); empty(fn.node) {
			continue
		}
		f := Function{File: fn.file, Line: fn.node.Line}
		if name := yamldoc.Value(step.node, "name"); name != nil && name.Kind == yaml.ScalarNode {
			f.Step = name.Value
		}
		f.Ref, f.Kind = functionRef(fn.node)
		out = append(out, f)
	}
	return out
}

func empty(n *yaml.Node) bool {
	return n == nil || yamldoc.IsNull(n) || (n.Kind == yaml.ScalarNode && n.Value == "")
}

func functionRef(n *yaml.Node) (ref, kind string) {
	if n.Kind == yaml.ScalarNode {
		return n.Value, classify(n.Value)
	}
	var v any
	_ = n.Decode(&v) //nolint:errcheck // a node that doesn't decode renders as null, and stays untrusted
	if ref, ok := structured(v); ok {
		return ref, Remote
	}
	rendered, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v), Remote
	}
	return string(rendered), Remote
}

func structured(v any) (string, bool) {
	m, ok := v.(map[string]any)
	if !ok || len(m) != 1 {
		return "", false
	}
	if git, ok := m["git"].(map[string]any); ok {
		return gitRef(git)
	}
	if oci, ok := m["oci"].(map[string]any); ok {
		return ociRef(oci)
	}
	return "", false
}

func gitRef(git map[string]any) (string, bool) {
	url, rev := text(git["url"]), text(git["rev"])
	if url == "" || rev == "" {
		return "", false
	}
	ref := hostPath(url)
	dir, file := strings.Trim(text(git["dir"]), "/"), text(git["file"])
	switch {
	case dir != "" && file != "":
		ref += "/-/" + dir + "/" + file
	case dir != "":
		ref += "/-/" + dir
	case file != "":
		ref += "/-/" + file
	}
	return ref + "@" + rev, true
}

func ociRef(oci map[string]any) (string, bool) {
	registry := strings.TrimSuffix(strings.TrimSpace(text(oci["registry"])), "/")
	repository := strings.Trim(strings.TrimSpace(text(oci["repository"])), "/")
	tag := text(oci["tag"])
	if registry == "" || repository == "" || tag == "" {
		return "", false
	}
	return registry + "/" + repository + ":" + tag, true
}

func text(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

func hostPath(url string) string {
	s := strings.TrimSpace(url)
	if _, after, ok := strings.Cut(s, "://"); ok {
		s = after
	}
	if host, path, ok := strings.Cut(s, "/"); ok {
		if _, after, ok := strings.CutLast(host, "@"); ok {
			s = after + "/" + path
		}
	}
	return strings.TrimSuffix(strings.TrimSuffix(s, "/"), ".git")
}

const Remote = "remote"

func classify(ref string) string {
	switch {
	case strings.HasPrefix(ref, "./"), strings.HasPrefix(ref, "../"), strings.HasPrefix(ref, "/"):
		return "local"
	case strings.HasPrefix(ref, "builtin://"):
		return "builtin"
	}
	return Remote
}
