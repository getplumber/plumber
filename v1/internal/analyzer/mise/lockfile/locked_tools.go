package lockfile

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

type lockedToolsInput struct {
	Configs          []requestingConfig     `json:"configs"`
	LockfileVersions map[string]int64       `json:"lockfile_versions"`
	ToolVersions     []toolVersions         `json:"tool_versions"`
	Config           policyinput.Exemptions `json:"config"`
}

type requestingConfig struct {
	policyinput.Pairing

	Tools []matchedTool `json:"tools"`
}

type matchedTool struct {
	declaredTool

	Locked bool `json:"locked"`
}

type toolVersions struct {
	Path     string         `json:"path"`
	Project  string         `json:"project"`
	Known    bool           `json:"known"`
	Locked   bool           `json:"locked_mode"`
	Tools    []asdfTool     `json:"tools"`
	Declared map[string]any `json:"declared"`
}

type asdfTool struct {
	declaredTool

	MiseName string `json:"mise_name"`
}

func LockedTools(cfg setting.Toggle, exempt policyinput.Exemptions) check.Check {
	return check.New("locked_tools", "mise.lockfile.locked_tools", cfg, func(doc *document.Document) (any, error) {
		input := lockedToolsInput{Configs: []requestingConfig{}, LockfileVersions: map[string]int64{}, ToolVersions: asdfFiles(doc), Config: exempt}
		indexes := map[string]*policyinput.LockfileIndex{}
		for path, l := range doc.Lockfiles {
			input.LockfileVersions[path] = l.LockfileVersion
			indexes[path] = policyinput.NewLockfileIndex(l)
		}
		for c := range doc.ReadConfigs() {
			out := requestingConfig{Pairing: policyinput.Pair(c), Tools: []matchedTool{}}
			for _, t := range c.Tools {
				out.Tools = append(out.Tools, matchedTool{Request: policyinput.RequestOf(t), Platforms: platforms(t.OS), Locked: indexes[c.Lockfile.Path].Has(t)})
			}
			input.Configs = append(input.Configs, out)
		}
		return input, nil
	}).WithNeeds(need.Configs, need.Lockfiles, need.ToolVersions)
}

func asdfFiles(doc *document.Document) []toolVersions {
	declared := map[string]map[string]any{}
	unread := map[string]bool{}
	for _, folder := range doc.UnreadFolders {
		unread[model.FolderProject(folder)] = true
	}
	for _, c := range doc.Configs {
		project := c.Location.Project
		unread[project] = unread[project] || c.Unread
		for _, t := range c.Tools {
			if declared[project] == nil {
				declared[project] = map[string]any{}
			}
			declared[project][model.ToolName(t.Name)] = struct{}{}
		}
	}
	out := []toolVersions{}
	for _, file := range doc.ToolVersions {
		project := model.Parent(file.Plumber.Path)
		f := toolVersions{Path: file.Plumber.Path, Project: project, Locked: doc.LockedMode(project), Known: !unread[project], Tools: []asdfTool{}, Declared: declared[project]}
		if f.Declared == nil {
			f.Declared = map[string]any{}
		}
		for _, t := range file.Tools {
			f.Tools = append(f.Tools, asdfTool{Request: policyinput.RequestOf(t), Platforms: platforms(t.OS), MiseName: model.ToolName(t.Name)})
		}
		out = append(out, f)
	}
	return out
}
