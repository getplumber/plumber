// Package json writes the report of a run as JSON.
package json

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/getplumber/plumber/v1/internal/finding"
)

// Report is the JSON report of a run.
type Report struct {
	// Findings are in the order of finding.Sort. An analysis that found
	// nothing has an empty list, never null.
	Findings []finding.Finding `json:"findings"`
}

// Write writes the report of findings to w, indented by two spaces.
func Write(w io.Writer, findings []finding.Finding) error {
	r := Report{Findings: findings}
	if r.Findings == nil {
		r.Findings = []finding.Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		return fmt.Errorf("write the JSON report: %w", err)
	}
	return nil
}

// WriteFile writes the report of findings to the file at path.
func WriteFile(path string, findings []finding.Finding) error {
	var b bytes.Buffer
	if err := Write(&b, findings); err != nil {
		return err
	}
	if err := os.WriteFile(path, b.Bytes(), 0o644); err != nil { //nolint:gosec // a report, readable like any output file
		return fmt.Errorf("write the report: %w", err)
	}
	return nil
}
