package report

import "github.com/getplumber/plumber/v1/internal/finding"

type Report struct {
	Findings []finding.Finding
	Paths    []finding.Path
	Degraded []Degradation
}

type Degradation struct {
	Subject string
	Reason  string
	NotRun  bool
}
