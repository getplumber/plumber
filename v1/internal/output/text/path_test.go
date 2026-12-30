package text

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/report"
)

func TestPrinterPath(t *testing.T) {
	t.Parallel()
	entry := finding.Step{Technique: "T1195.001", Kind: "entry", File: "a.yml", Line: 1, Text: "someone takes over `x`"}
	link := finding.Step{Kind: "link", Code: "GH-WORKFLOW-CONTAINER-2", File: "a.yml", Line: 1, Text: "the job runs `x`"}
	key := finding.Step{Technique: "T1552", Kind: "goal", File: "b.yml", Line: 9, Text: "the job holds `KEY`"}
	token := finding.Step{Technique: "T1552", Kind: "goal", File: "b.yml", Line: 4, Text: "the job holds `TOKEN`"}
	foreign := link
	foreign.File = "https://github.com/o/r/blob/v1/action.yml"
	lines := map[finding.Place]string{{File: "a.yml", Line: 1}: "image: x", {File: "b.yml", Line: 9}: "KEY: 1"}
	tests := []struct {
		name  string
		steps []finding.Step
		want  string
	}{
		{
			name:  "one line for the entry and the link, goals by line, another file, a line that isn't read",
			steps: []finding.Step{entry, link, key, token},
			want: ` C  T

    a.yml
    ╔═   1 │   image: x
    ║      │          ╦
    ║      │          ╚═ FIX HERE: the job runs x
    ║  b.yml
    ╠▶   4 │   the job holds TOKEN
    ╚▶   9 │   KEY: 1
           │   the job holds KEY

    Fix      add the digest of the image: image@sha256:<digest>
    Labels   CICD-SEC-3 · CWE-494 · T1195.001 · T1552

`,
		},
		{
			name: "settings and a barrier",
			steps: []finding.Step{
				{Kind: "link", Code: "GL-PROJECT-VARIABLES-1", Text: "every pipeline gets `TOKEN`"},
				{Kind: "barrier", Text: "a member must start it"},
				{Kind: "goal", Text: "the job holds `TOKEN`"},
			},
			want: ` C  T

    settings
    ╔═     │   FIX HERE: every pipeline gets TOKEN
    ╚▶     │   the job holds TOKEN

    Barrier  a member must start it
    Fix      protect the variable in Settings > CI/CD > Variables
    Labels   CICD-SEC-5 · CWE-732

`,
		},
		{
			name:  "a line to fix in another repository",
			steps: []finding.Step{foreign},
			want: ` C  T

    o/r@v1:action.yml
    ╚═   1 │   the job runs x

    Fix      this file is in another repository: ask its owner to fix it, or stop importing it
    Labels   CICD-SEC-3 · CWE-494

`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := newPrinter(report.Report{Lines: lines})
			p.path(finding.Path{Grade: "C", Title: "T", Steps: tt.steps})
			assert.Equal(t, tt.want, p.out.String())
		})
	}
}

func TestPrinterPaths(t *testing.T) {
	t.Parallel()
	var paths []finding.Path
	for _, title := range []string{"a", "b", "c", "d", "e", "f", "f", "g"} {
		paths = append(paths, finding.Path{Grade: "C", Title: title})
	}
	tests := []struct {
		name  string
		paths []finding.Path
		want  string
	}{
		{name: "none"},
		{name: "five in full, then one line each", paths: paths, want: " 3 more paths\n\n   C  f (2 times)\n   C  g\n\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := newPrinter(report.Report{Paths: tt.paths})
			p.paths()
			assert.True(t, strings.HasSuffix(p.out.String(), tt.want), p.out.String())
			assert.Equal(t, len(tt.paths) > 0, strings.Contains(p.out.String(), " C  e\n"))
		})
	}
}

func TestPrinterSameResult(t *testing.T) {
	t.Parallel()
	pathAt := func(title string, line int) finding.Path {
		return finding.Path{Grade: "E", Title: title, Steps: []finding.Step{{Kind: "link", Code: "GH-WORKFLOW-RUN-1", File: "a.yml", Line: line}}}
	}
	path := pathAt("T", 1)
	tests := []struct {
		name   string
		others []finding.Path
		want   string
	}{
		{name: "the only path"},
		{name: "another result, and the same line to fix", others: []finding.Path{pathAt("U", 2), path}},
		{name: "one more line to fix", others: []finding.Path{pathAt("T", 2), pathAt("T", 2)}, want: "    Note     1 other path has the same result: fix both to close it\n"},
		{name: "two more", others: []finding.Path{pathAt("T", 2), pathAt("T", 3)}, want: "    Note     2 other paths have the same result: fix them all to close it\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := newPrinter(report.Report{Paths: append([]finding.Path{path}, tt.others...)})
			p.sameResult(path, path.Steps[0])
			assert.Equal(t, tt.want, p.out.String())
		})
	}
}
