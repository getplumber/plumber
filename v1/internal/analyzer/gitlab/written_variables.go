package gitlab

import (
	"maps"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

type writtenVariable struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	Job   string `json:"job"`
	File  string `json:"file"`
	Line  int    `json:"line"`
}

func writtenVariables(ci *model.Config) []writtenVariable {
	out := written(ci.Variables, "")
	for _, job := range ci.Jobs {
		out = append(out, written(job.Variables, job.Name)...)
	}
	return out
}

func written(vars map[string]model.Variable, job string) []writtenVariable {
	out := []writtenVariable{}
	for _, name := range slices.Sorted(maps.Keys(vars)) {
		v := vars[name]
		out = append(out, writtenVariable{Name: name, Value: v.Value, Job: job, File: v.File, Line: v.Line})
	}
	return out
}

func upperAll(names []string) []string {
	out := make([]string, 0, len(names))
	for _, name := range names {
		out = append(out, strings.ToUpper(name))
	}
	return out
}
