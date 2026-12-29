package json

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/report"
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
		paths    []finding.Path
		score    *report.Score
		want     want
	}{
		{
			name:     "one finding",
			findings: []finding.Finding{{Code: "GL-CI-IMAGE-3", Analyzer: "gitlab", Control: "c", Severity: "high", File: "f", Line: 2, Job: "j", Message: "a > b"}},
			want: want{error: assert.NoError, output: `{
  "findings": [
    {
      "code": "GL-CI-IMAGE-3",
      "analyzer": "gitlab",
      "control": "c",
      "severity": "high",
      "file": "f",
      "line": 2,
      "job": "j",
      "message": "a > b"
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
		{
			name:  "a score",
			score: &report.Score{Grade: "B", Points: 80},
			want:  want{error: assert.NoError, output: "{\n  \"plumberScore\": {\n    \"grade\": \"B\",\n    \"points\": 80\n  },\n  \"findings\": []\n}\n"},
		},
		{
			name:  "a path, without the file of a setting",
			paths: []finding.Path{{Analyzer: "gitlab", Grade: "D", Title: "t", Steps: []finding.Step{{Kind: "link", Code: "c", File: "f", Line: 2, Text: "a"}, {Kind: "barrier", Text: "b"}}}},
			want: want{error: assert.NoError, output: `{
  "paths": [
    {
      "analyzer": "gitlab",
      "grade": "D",
      "title": "t",
      "steps": [
        {
          "kind": "link",
          "code": "c",
          "file": "f",
          "line": 2,
          "text": "a"
        },
        {
          "kind": "barrier",
          "text": "b"
        }
      ]
    }
  ],
  "findings": []
}
`},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var b bytes.Buffer
			tt.want.error(t, Write(&b, report.Report{Findings: tt.findings, Paths: tt.paths, Score: tt.score}))
			assert.Equal(t, tt.want.output, b.String())
		})
	}
}

func TestWriteFile(t *testing.T) {
	t.Parallel()
	const emptyReport = "{\n  \"findings\": []\n}\n"
	type want struct {
		error  assert.ErrorAssertionFunc
		report string
	}
	tests := []struct {
		name string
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
			err := WriteFile(path, report.Report{})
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
