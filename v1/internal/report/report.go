package report

import "github.com/getplumber/plumber/v1/internal/finding"

type Report struct {
	Findings []finding.Finding
}
