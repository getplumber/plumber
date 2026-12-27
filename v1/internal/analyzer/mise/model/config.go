package model

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"

	"github.com/getplumber/plumber/v1/internal/tomldoc"
)

type Config struct {
	Path     string
	Tools    []Tool
	Settings Settings
	Monorepo Monorepo
}

type Tool struct {
	Name     string
	Version  string
	Path     string
	Prefix   string
	Ref      string
	Unquoted bool
	OS       []string
	Line     int
}

func (t Tool) Request() string {
	switch {
	case t.Path != "":
		return "path:" + t.Path
	case t.Prefix != "":
		return "prefix:" + t.Prefix
	case t.Ref != "":
		return "ref:" + t.Ref
	}
	return t.Version
}

type Settings struct {
	Lockfile     *bool
	LockfileLine int
}

type Monorepo struct {
	Lockfile bool
}

var toolOptions = regexp.MustCompile(`\[[^\]]*\]$`)

func ParseConfig(path string, data []byte) (*Config, error) {
	doc, err := tomldoc.Parse(data)
	if err != nil {
		return nil, err
	}
	c := &Config{Path: path, Tools: tools(doc)}
	if on, ok := table(doc.Values, "settings")["lockfile"].(bool); ok {
		c.Settings = Settings{Lockfile: &on, LockfileLine: doc.Line("settings", "lockfile")}
	}
	if on, ok := table(doc.Values, "monorepo")["lockfile"].(bool); ok {
		c.Monorepo.Lockfile = on
	}
	return c, nil
}

func table(values map[string]any, key string) map[string]any {
	t, ok := values[key].(map[string]any)
	if !ok {
		return nil
	}
	return t
}

func text(value any) string {
	s, ok := value.(string)
	if !ok {
		return ""
	}
	return s
}

func tools(doc *tomldoc.Document) []Tool {
	var out []Tool
	all := table(doc.Values, "tools")
	for _, key := range slices.Sorted(maps.Keys(all)) {
		for _, t := range requests(doc, all[key], "tools", key) {
			t.Name = toolOptions.ReplaceAllString(key, "")
			out = append(out, t)
		}
	}
	return out
}

func requests(doc *tomldoc.Document, value any, path ...string) []Tool {
	at := Tool{Line: doc.Line(path...)}
	switch v := value.(type) {
	case []any:
		var out []Tool
		for i, item := range v {
			out = append(out, requests(doc, item, append(slices.Clone(path), strconv.Itoa(i))...)...)
		}
		return out
	case map[string]any:
		return options(doc, v, at, path)
	case string:
		at.Version = v
	default:
		at.Version, at.Unquoted = fmt.Sprint(v), true
	}
	return []Tool{at}
}

func options(doc *tomldoc.Document, table map[string]any, at Tool, path []string) []Tool {
	out := []Tool{at}
	if version, ok := table["version"]; ok {
		out = requests(doc, version, append(slices.Clone(path), "version")...)
	} else {
		out[0].Path, out[0].Prefix, out[0].Ref = text(table["path"]), text(table["prefix"]), text(table["ref"])
	}
	for i := range out {
		out[i].OS = texts(table["os"])
	}
	return out
}

func texts(value any) []string {
	switch v := value.(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, item := range v {
			out = append(out, text(item))
		}
		return out
	}
	return nil
}
