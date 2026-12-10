package json

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/getplumber/plumber/v1/internal/finding"
)

type Report struct {
	Findings []finding.Finding `json:"findings"`
}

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
