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
	Texts      []Text   `json:"-"`
	Conditions []string `json:"-"`
	Advisories []string `json:"-"`
	Missing    string   `json:"-"`

	Installs []Install `json:"-"`

	Convention bool `json:"-"`

	Path *Path `json:"-"`
}

type Place struct {
	File string `json:"file"`
	Line int    `json:"line"`
}

func (p Place) Compare(other Place) int {
	return cmp.Or(cmp.Compare(p.File, other.File), cmp.Compare(p.Line, other.Line))
}

type Text struct {
	Ref        string   `json:"ref"`
	Via        []Place  `json:"via"`
	Conditions []string `json:"conditions"`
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

func (f Finding) WithTexts(texts []Text) Finding {
	if len(texts) == 0 {
		return f
	}
	f.Texts, f.Refs, f.Conditions = texts, nil, slices.Clone(texts[0].Conditions)
	for _, t := range texts {
		f.Conditions = slices.DeleteFunc(f.Conditions, func(c string) bool { return !slices.Contains(t.Conditions, c) })
		if !slices.Contains(f.Refs, t.Ref) {
			f.Refs = append(f.Refs, t.Ref)
		}
	}
	return f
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
