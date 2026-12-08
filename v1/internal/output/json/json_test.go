package json

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/finding"
)

func TestWrite(t *testing.T) {
	t.Parallel()
	type want struct {
		error  assert.ErrorAssertionFunc
		output string
	}
	tests := []struct {
		name     string
		findings []finding.Finding
		want     want
	}{
		{
			name:     "one finding",
			findings: []finding.Finding{{Code: "ISSUE-103", Control: "c", Severity: "high", File: "f", Line: 2, Job: "j", Message: "m"}},
			want: want{error: assert.NoError, output: `{
  "findings": [
    {
      "code": "ISSUE-103",
      "control": "c",
      "severity": "high",
      "file": "f",
      "line": 2,
      "job": "j",
      "message": "m"
    }
  ]
}
`},
		},
		{
			name:     "no finding is an empty list, not null",
			findings: nil,
			want:     want{error: assert.NoError, output: "{\n  \"findings\": []\n}\n"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var b bytes.Buffer
			tt.want.error(t, Write(&b, tt.findings))
			assert.Equal(t, tt.want.output, b.String())
		})
	}
}

func TestWriteFile(t *testing.T) {
	t.Parallel()
	const emptyReport = "{\n  \"findings\": []\n}\n"
	type want struct {
		error  assert.ErrorAssertionFunc
		report string // in the file
	}
	tests := []struct {
		name string
		// path is where the report goes: "file" for a file of the test's
		// temporary directory, otherwise a path.
		path string
		want want
	}{
		{name: "file", path: "file", want: want{error: assert.NoError, report: emptyReport}},
		{
			name: "file in a directory that doesn't exist",
			path: "/nonexistent/dir/report.json",
			want: want{error: func(t assert.TestingT, err error, msgAndArgs ...any) bool {
				return assert.ErrorContains(t, err, "write the report: ", msgAndArgs...)
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := tt.path
			if path == "file" {
				path = filepath.Join(t.TempDir(), "report.json")
			}
			err := WriteFile(path, nil)
			tt.want.error(t, err)
			if err != nil {
				return
			}
			data, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, tt.want.report, string(data))
		})
	}
}
