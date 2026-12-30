// Package tasks prepares what the checks of mise.tasks decide on.
package tasks

import (
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
	"github.com/getplumber/plumber/v1/internal/check"
	configmise "github.com/getplumber/plumber/v1/internal/config/mise"
	"github.com/getplumber/plumber/v1/internal/pathglob"
)

type requiredTasksInput struct {
	Projects []tasksProject        `json:"projects"`
	Folders  map[string]taskFolder `json:"folders"`
	Includes map[string][]task     `json:"includes"`
	Config   requiredTasksSettings `json:"config"`
}

type tasksProject struct {
	Config  string   `json:"config"`
	Folders []string `json:"folders"`
}

type taskFolder struct {
	Unread         bool          `json:"unread"`
	Tasks          []task        `json:"tasks"`
	Includes       []taskInclude `json:"includes"`
	IncludesFrom   string        `json:"includes_from"`
	Excludes       []string      `json:"excludes"`
	ExcludesFrom   string        `json:"excludes_from"`
	ExcludesUnread bool          `json:"excludes_unread"`
	DisablePaths   []string      `json:"disable_paths"`
	Skip           []string      `json:"skip"`
}

type taskInclude struct {
	Name   string `json:"name"`
	Glob   string `json:"glob"`
	Unread bool   `json:"unread"`
}

type task struct {
	Name  string   `json:"name"`
	Alias []string `json:"alias"`
	Files []string `json:"files"`
}

type requiredTasksSettings struct {
	policyinput.Exemptions

	Required []string `json:"required"`
}

func RequiredTasks(cfg configmise.RequiredTasks, exempt policyinput.Exemptions) check.Check {
	return check.New("required_tasks", "mise.tasks.required_tasks", cfg, func(doc *document.Document) (any, error) {
		input := requiredTasksInput{
			Projects: []tasksProject{},
			Folders:  map[string]taskFolder{},
			Includes: map[string][]task{},
			Config:   requiredTasksSettings{Exemptions: exempt, Required: policyinput.List(cfg.Required)},
		}
		for _, p := range doc.Projects {
			input.Folders[p.Folder] = folderTasks(p)
		}
		for _, p := range doc.Projects {
			c := p.Config()
			if c == nil {
				continue
			}
			folders := slices.DeleteFunc(model.Parents(p.Folder), func(folder string) bool {
				_, ok := input.Folders[folder]
				return !ok
			})
			input.Projects = append(input.Projects, tasksProject{Config: c.Plumber.Path, Folders: folders})
		}
		for g, tasks := range doc.Tasks {
			input.Includes[g] = make([]task, 0, len(tasks))
			for _, t := range tasks {
				input.Includes[g] = append(input.Includes[g], declared(t.Task, t.Path, t.Target))
			}
		}
		return input, nil
	}).WithNeeds(need.Configs, need.Tasks)
}

func folderTasks(p *document.Project) taskFolder {
	out := taskFolder{
		Unread: p.Unread, Tasks: []task{}, Skip: []string{},
		Includes: []taskInclude{}, IncludesFrom: p.IncludesFrom,
		Excludes: below(p.Excludes), ExcludesFrom: p.ExcludesFrom, ExcludesUnread: p.ExcludesUnread,
		DisablePaths: below(p.DisablePaths),
	}
	for _, c := range p.Configs {
		for _, t := range c.Tasks {
			out.Tasks = append(out.Tasks, declared(t, c.Plumber.Path))
		}
		out.Skip = append(out.Skip, c.Settings.Task.Skip...)
	}
	for _, include := range p.Includes {
		out.Includes = append(out.Includes, taskInclude(include))
	}
	return out
}

func below(globs []string) []string {
	out := make([]string, 0, 2*len(globs))
	for _, g := range globs {
		out = append(out, pathglob.Below(g)...)
	}
	return out
}

func declared(t model.Task, files ...string) task {
	return task{Name: t.Name, Alias: policyinput.List(t.Alias), Files: files}
}
