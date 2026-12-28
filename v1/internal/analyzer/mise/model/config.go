package model

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/getplumber/plumber/v1/internal/tomldoc"
)

type Config struct {
	Path       string
	Tools      []Tool
	Tasks      []Task
	TaskConfig TaskConfig
	Settings   Settings
	Monorepo   Monorepo
}

type Tool struct {
	Name     string
	Version  string
	Path     string
	Prefix   string
	Ref      string
	Unquoted bool
	OS       []string
	Options  []Option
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
	if kind, name, ok := strings.Cut(t.Version, "-"); ok && slices.Contains(refKinds, kind) {
		return kind + ":" + name
	}
	return t.Version
}

var refKinds = []string{"branch", "ref", "rev", "tag"}

type Settings struct {
	Lockfile        *bool
	LockfileLine    int
	URLReplacements []URLReplacement
	Task            TaskSettings
}

type URLReplacement struct {
	From string
	To   string
	Line int
}

type Monorepo struct {
	Lockfile bool
}

func ParseConfig(path string, data []byte) (*Config, error) {
	doc, err := tomldoc.Parse(data)
	if err != nil {
		return nil, err
	}
	c := &Config{Path: path, Tools: tools(doc), Tasks: tasks(table(doc.Values, "tasks")), TaskConfig: taskConfig(table(doc.Values, "task_config"))}
	if on, ok := table(doc.Values, "settings")["lockfile"].(bool); ok {
		c.Settings = Settings{Lockfile: &on, LockfileLine: doc.Line("settings", "lockfile")}
	}
	c.Settings.Task = taskSettings(table(doc.Values, "settings"))
	replacements := table(table(doc.Values, "settings"), "url_replacements")
	for _, from := range slices.Sorted(maps.Keys(replacements)) {
		for _, to := range texts(replacements[from]) {
			line := doc.Line("settings", "url_replacements", from)
			c.Settings.URLReplacements = append(c.Settings.URLReplacements, URLReplacement{From: from, To: to, Line: line})
		}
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
		name, options := SplitOptions(key, doc.Line("tools", key))
		found := requests(doc, all[key], "tools", key)
		for i := range found {
			found[i].Name = name
			found[i].Options = slices.Concat(options, found[i].Options)
		}
		out = append(out, found...)
	}
	return out
}

func requests(doc *tomldoc.Document, value any, path ...string) []Tool {
	switch v := value.(type) {
	case []any:
		var out []Tool
		for i, item := range v {
			out = append(out, requests(doc, item, append(path, strconv.Itoa(i))...)...)
		}
		return out
	case map[string]any:
		return []Tool{request(doc, v, path)}
	}
	t := Tool{Line: doc.Line(path...)}
	t.Version, t.Unquoted = version(value)
	return []Tool{t}
}

func request(doc *tomldoc.Document, values map[string]any, path []string) Tool {
	t := Tool{Line: doc.Line(path...), OS: texts(values["os"]), Options: readOptions(values, func(at ...string) int {
		return doc.Line(slices.Concat(path, at)...)
	})}
	if v, ok := values["version"]; ok {
		t.Line = doc.Line(append(slices.Clone(path), "version")...)
		t.Version, t.Unquoted = version(v)
		return t
	}
	t.Path, t.Prefix, t.Ref = text(values["path"]), text(values["prefix"]), text(values["ref"])
	return t
}

func version(value any) (version string, unquoted bool) {
	if s, ok := value.(string); ok {
		return s, false
	}
	return fmt.Sprint(value), true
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
