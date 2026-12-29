package attack

import "github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"

const (
	scriptControl    = "ci.script"
	variablesControl = "project.variables"
)

type link struct {
	Code string   `json:"code"`
	File string   `json:"file"`
	Line int      `json:"line"`
	Refs []string `json:"refs"`
}

type job struct {
	Name  string   `json:"name"`
	File  string   `json:"file"`
	Line  int      `json:"line"`
	Rules []rule   `json:"rules"`
	Only  []string `json:"only"`
}

type rule struct {
	model.Rule

	File string `json:"file"`
	Line int    `json:"line"`
}

func jobOf(j model.Job) job {
	return job{Name: j.Name, File: j.Plumber.File, Line: j.Plumber.Line, Rules: rules(j.Rules), Only: append([]string{}, j.Only...)}
}

func rules(from []model.Rule) []rule {
	out := []rule{}
	for _, r := range from {
		out = append(out, rule{Rule: r, File: r.Plumber.File, Line: r.Plumber.Line})
	}
	return out
}
