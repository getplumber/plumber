package report

import (
	"github.com/getplumber/plumber/v1/internal/config"
	"github.com/getplumber/plumber/v1/internal/finding"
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
	Grade  config.Grade `json:"grade"`
	Points int          `json:"points"`
}

type Degradation struct {
	Subject string
	Reason  string
	NotRun  bool
}
