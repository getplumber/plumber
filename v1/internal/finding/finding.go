// Package finding holds the findings the controls raise.
package finding

import (
	"cmp"
	"slices"
)

// Finding is one problem a control found, at the file and line of the node
// that raised it.
type Finding struct {
	// Code is the ISSUE code, such as ISSUE-102.
	Code string `json:"code"`
	// Control is the key of the control in .plumber.yaml.
	Control string `json:"control"`
	// Severity is the base severity of the code: low, medium, high or
	// critical.
	Severity string `json:"severity"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Job      string `json:"job"`
	// Image is the image reference as written, for an image finding.
	Image string `json:"image,omitempty"`
	// Tag is the image's tag, for an image finding.
	Tag     string `json:"tag,omitempty"`
	Message string `json:"message"`
}

// Sort sorts findings by file, line, code, job and image, the order of the
// report.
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
