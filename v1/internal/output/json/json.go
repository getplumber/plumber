// Package json writes the JSON report.
package json

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/report"
)

type document struct {
	Score    *report.Score     `json:"plumberScore,omitempty"`
	Paths    []finding.Path    `json:"paths,omitempty"`
	Findings []finding.Finding `json:"findings"`
}

func Write(w io.Writer, r report.Report) error {
	doc := document{Score: r.Score, Paths: r.Paths, Findings: r.Findings}
	if doc.Findings == nil {
		doc.Findings = []finding.Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return fmt.Errorf("write the JSON report: %w", err)
	}
	return nil
}

func WriteFile(path string, r report.Report) error {
	var b bytes.Buffer
	if err := Write(&b, r); err != nil {
		return err
	}
	if err := os.WriteFile(path, b.Bytes(), 0o644); err != nil { //nolint:gosec // a report, readable like any output file
		return fmt.Errorf("write the report: %w", err)
	}
	return nil
}
