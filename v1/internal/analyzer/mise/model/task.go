package model

import (
	"bytes"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/tomldoc"
)

var DefaultTaskFolders = []string{"mise-tasks", ".mise-tasks", ".mise/tasks", ".config/mise/tasks", "mise/tasks"}

var TaskPatterns = taskPatterns()

func taskPatterns() []string {
	patterns := slices.Clone(DefaultTaskFolders)
	for i := range patterns {
		patterns[i] = "**/" + patterns[i]
	}
	return patterns
}

type Task struct {
	Name  string
	Alias []string
}

type TaskConfig struct {
	Includes []string
	Excludes []string
	Cascade  *bool
}

type TaskSettings struct {
	DisablePaths []string
	Skip         []string
}

type TaskFile struct {
	Tasks []Task
}

func tasks(values map[string]any) []Task {
	var out []Task
	for _, name := range slices.Sorted(maps.Keys(values)) {
		out = append(out, Task{Name: name, Alias: texts(table(values, name)["alias"])})
	}
	return out
}

func taskConfig(values map[string]any) TaskConfig {
	c := TaskConfig{Includes: entries(values["includes"]), Excludes: entries(values["excludes"])}
	if on, ok := values["cascade"].(bool); ok {
		c.Cascade = &on
	}
	return c
}

func entries(value any) []string {
	if _, ok := value.([]any); !ok {
		return nil
	}
	return append([]string{}, texts(value)...)
}

func taskSettings(settings map[string]any) TaskSettings {
	read := func(key string) []string {
		return slices.Concat(texts(table(settings, "task")[key]), texts(settings["task."+key]), texts(settings["task_"+key]))
	}
	return TaskSettings{DisablePaths: read("disable_paths"), Skip: read("skip")}
}

func ParseTaskFile(_ string, data []byte) (*TaskFile, error) {
	doc, err := tomldoc.Parse(data)
	if err != nil {
		return nil, err
	}
	return &TaskFile{Tasks: tasks(doc.Values)}, nil
}

var taskHeader = regexp.MustCompile(`^\s*(?:#|//|::)\s*(?:MISE|\[MISE\])\s+(\S.*)$`)

func ScriptAliases(script []byte) []string {
	var out []string
	for line := range bytes.Lines(script) {
		header := taskHeader.FindSubmatch(bytes.TrimRight(line, "\r\n"))
		if header == nil {
			continue
		}
		if doc, err := tomldoc.Parse(header[1]); err == nil {
			out = append(out, texts(doc.Values["alias"])...)
		}
	}
	return out
}

var scriptExtensions = []string{
	".sh", ".bash", ".zsh", ".fish", ".ksh", ".nu", ".js", ".mjs", ".cjs", ".ts",
	".py", ".rb", ".pl", ".php", ".lua", ".ps1", ".bat", ".cmd",
}

func ScriptTask(script string) string {
	if ext := path.Ext(script); slices.Contains(scriptExtensions, strings.ToLower(ext)) {
		script = strings.TrimSuffix(script, ext)
	}
	if path.Base(script) == "_default" {
		script = Parent(script)
	}
	return strings.ReplaceAll(script, "/", ":")
}
