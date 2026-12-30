package finding

import (
	"cmp"
	"slices"

	"github.com/getplumber/plumber/v1/internal/config"
)

const (
	KindBarrier = "barrier"
	KindGoal    = "goal"
)

type Path struct {
	Analyzer string       `json:"analyzer"`
	Grade    config.Grade `json:"grade"`
	Title    string       `json:"title"`
	Steps    []Step       `json:"steps"`

	Also  []Source `json:"-"`
	Whole bool     `json:"-"`
}

type Source struct {
	Code string   `json:"code"`
	File string   `json:"file"`
	Line int      `json:"line"`
	Refs []string `json:"refs"`
}

func (p Path) Goals() int {
	texts := map[string]bool{}
	for _, s := range p.Steps {
		if s.Kind == KindGoal {
			texts[s.Text] = true
		}
	}
	return len(texts)
}

type Step struct {
	Kind string `json:"kind"`
	Code string `json:"code,omitempty"`
	File string `json:"file,omitempty"`
	Line int    `json:"line,omitempty"`
	Text string `json:"text"`

	Technique string `json:"technique,omitempty"`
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
