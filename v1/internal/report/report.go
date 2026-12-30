// Package report defines what a run returns.
package report

import (
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/grade"
)

type Report struct {
	Findings  []finding.Finding
	Paths     []finding.Path
	Degraded  []Degradation
	Unchecked []string
	Score     *Score
	Lines     map[finding.Place]string
}

type Score struct {
	Grade  grade.Grade `json:"grade"`
	Points int         `json:"points"`
}

func (s Score) Passes(minimum int) bool {
	return s.Points >= minimum
}

type Degradation struct {
	Subject string
	Reason  string
	NotRun  bool
}
