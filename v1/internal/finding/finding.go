// Package finding defines findings and attack paths, and their order in a report.
package finding

import (
	"cmp"
	"slices"
)

type Finding struct {
	Code     string `json:"code"`
	Analyzer string `json:"analyzer"`
	Control  string `json:"control"`
	Severity string `json:"severity"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Job      string `json:"job"`
	Image    string `json:"image,omitempty"`
	Tag      string `json:"tag,omitempty"`
	Message  string `json:"message"`

	Check      string   `json:"-"`
	Refs       []string `json:"-"`
	Conditions []string `json:"-"`
	Advisories []string `json:"-"`
	Missing    string   `json:"-"`

	Installs []Install `json:"-"`

	Convention bool `json:"-"`

	Path *Path `json:"-"`
}

type Place struct {
	File string
	Line int
}

type Install struct {
	Tool      string   `json:"tool"`
	Source    string   `json:"source"`
	Project   string   `json:"project"`
	Platforms []string `json:"platforms"`
}

func AnyTool() Install {
	return Install{Tool: "*", Platforms: []string{}}
}

func (f Finding) HasRefsFrom(checks []string) bool {
	return len(f.Refs) > 0 && slices.Contains(checks, f.Control+"."+f.Check)
}

func Sort(findings []Finding) {
	slices.SortFunc(findings, func(a, b Finding) int {
		return cmp.Or(
			cmp.Compare(a.File, b.File),
			cmp.Compare(a.Line, b.Line),
			cmp.Compare(a.Code, b.Code),
			cmp.Compare(a.Job, b.Job),
			cmp.Compare(a.Image, b.Image),
		)
	})
}
