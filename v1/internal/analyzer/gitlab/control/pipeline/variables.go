package pipeline

import (
	"maps"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

type writtenVariable struct {
	Name  string `json:"name"`
	Key   string `json:"key"`
	Value string `json:"value"`
	Job   string `json:"job"`
	File  string `json:"file"`
	Line  int    `json:"line"`
	Own   bool   `json:"own"`
}

func writtenVariables(ci *model.Config) []writtenVariable {
	out := written(ci, ci.Variables, "")
	for _, job := range ci.Jobs {
		out = append(out, written(ci, job.Variables, job.Name)...)
	}
	return out
}

func written(ci *model.Config, vars map[string]model.Variable, job string) []writtenVariable {
	out := []writtenVariable{}
	for _, name := range slices.Sorted(maps.Keys(vars)) {
		v := vars[name]
		out = append(out, writtenVariable{
			Name: name, Key: strings.ToUpper(name), Value: v.Value, Job: job,
			File: v.Plumber.File, Line: v.Plumber.Line, Own: !v.Plumber.Unlocated && slices.Contains(ci.Plumber.ProjectFiles, v.Plumber.File),
		})
	}
	return out
}
