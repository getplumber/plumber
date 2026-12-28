package document

import (
	"maps"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

type WrittenVariable struct {
	Name  string `json:"name"`
	Key   string `json:"key"`
	Value string `json:"value"`
	Job   string `json:"job"`
	File  string `json:"file"`
	Line  int    `json:"line"`
	Own   bool   `json:"own"`
}

func WrittenVariables(ci *model.Config) []WrittenVariable {
	out := WrittenVariablesIn(ci, ci.Variables, "")
	for _, job := range ci.Jobs {
		out = append(out, WrittenVariablesIn(ci, job.Variables, job.Name)...)
	}
	return out
}

func WrittenVariablesIn(ci *model.Config, vars map[string]model.Variable, job string) []WrittenVariable {
	out := []WrittenVariable{}
	for _, name := range slices.Sorted(maps.Keys(vars)) {
		v := vars[name]
		out = append(out, WrittenVariable{
			Name: name, Key: strings.ToUpper(name), Value: v.Value, Job: job,
			File: v.Plumber.File, Line: v.Plumber.Line, Own: !v.Plumber.Unlocated && slices.Contains(ci.Plumber.ProjectFiles, v.Plumber.File),
		})
	}
	return out
}
