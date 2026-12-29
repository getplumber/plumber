package finding

import (
	"cmp"
	"slices"
)

type Path struct {
	Analyzer string `json:"analyzer"`
	Grade    string `json:"grade"`
	Title    string `json:"title"`
	Steps    []Step `json:"steps"`
}

type Step struct {
	Kind string `json:"kind"`
	Code string `json:"code,omitempty"`
	File string `json:"file,omitempty"`
	Line int    `json:"line,omitempty"`
	Text string `json:"text"`
}

func SortPaths(paths []Path) {
	step := func(a, b Step) int {
		return cmp.Or(
			cmp.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line),
			cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Code, b.Code), cmp.Compare(a.Text, b.Text),
		)
	}
	slices.SortFunc(paths, func(a, b Path) int {
		return cmp.Or(cmp.Compare(b.Grade, a.Grade), slices.CompareFunc(a.Steps, b.Steps, step), cmp.Compare(a.Title, b.Title))
	})
}
