package model

import (
	"encoding/json"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

type Function struct {
	Ref        string `json:"ref"`
	Kind       string `json:"kind"`
	File       string `json:"file"`
	Line       int    `json:"line"`
	Unresolved bool   `json:"unresolved,omitempty"`
}

func (c *Config) functions(chain []ref) []Function {
	for _, r := range chain {
		written := c.value(r, "run")
		run, resolved := c.resolve(written)
		if !resolved {
			return []Function{c.unresolved(written)}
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
		if !c.spend(run.file, item.Line, 0) {
			return nil
		}
		step, resolved := c.resolve(ref{item, run.file})
		if !resolved {
			out = append(out, c.unresolved(ref{item, run.file}))
			continue
		}
		if step.node == nil || step.node.Kind != yaml.MappingNode {
			continue
		}
		written := c.value(step, "func")
		if empty(written.node) {
			written = c.value(step, "step")
		}
		fn, resolved := c.resolve(written)
		if !resolved {
			out = append(out, c.unresolved(written))
			continue
		}
		if empty(fn.node) {
			continue
		}
		if !c.charge(fn.file, fn.node.Line, yamldoc.Size(fn.node)) {
			return nil
		}
		f := Function{File: fn.file, Line: fn.node.Line}
		f.Ref, f.Kind = functionRef(fn.node)
		out = append(out, f)
	}
	return out
}

func (c *Config) unresolved(r ref) Function {
	c.charge(r.file, r.node.Line, yamldoc.Size(r.node))
	keys := make([]string, 0, len(r.node.Content))
	for _, key := range r.node.Content {
		keys = append(keys, yamldoc.Resolve(key).Value)
	}
	return Function{Ref: "!reference [" + strings.Join(keys, ", ") + "]", Kind: Remote, File: r.file, Line: r.node.Line, Unresolved: true}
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
