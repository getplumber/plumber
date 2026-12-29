package text

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/report"
)

func TestAcceptScore(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		score report.Score
		want  string
	}{
		{name: "a letter or points", score: report.Score{Grade: "C", Points: 56}, want: "to accept this score, run with --min-score C (or --min-score 56), or set it in .plumber.yaml:\n    analyze:\n      min_score: C"},
		{name: "an E", score: report.Score{Grade: "E", Points: 12}, want: "to accept this score, run with --min-score E (which accepts any score), or set it in .plumber.yaml:\n    analyze:\n      min_score: E"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, AcceptScore(tt.score))
		})
	}
}

func TestPrintable(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, text, want string
	}{
		{name: "plain text", text: "é `x`", want: "é `x`"},
		{name: "an escape code", text: "a\x1b[31mb", want: `a\x1b[31mb`},
		{name: "a hidden change of direction", text: "a\u202eb", want: `a\u202eb`},
		{name: "a command of GitHub's logs", text: "x ##[add-mask]y", want: "x ## [add-mask]y"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, printable(tt.text))
		})
	}
}

func TestDegraded(t *testing.T) {
	t.Parallel()
	type want struct {
		message string
	}
	tests := []struct {
		name     string
		degraded []report.Degradation
		want     want
	}{
		{
			name: "checks and reads, aligned",
			degraded: []report.Degradation{
				{Subject: "gitlab.project.variables.masked", Reason: "missing right", NotRun: true},
				{Subject: "gitlab.project.variables.protected", Reason: "missing right", NotRun: true},
				{Subject: "the script b.sh", Reason: "permission denied"},
			},
			want: want{message: "degraded: 2 checks not run, 1 read failed\n" +
				"  gitlab.project.variables.masked     missing right\n" +
				"  gitlab.project.variables.protected  missing right\n" +
				"  the script b.sh                     permission denied"},
		},
		{
			name:     "a file name can't add a line or drive the terminal",
			degraded: []report.Degradation{{Subject: "mise.x\n::error::é.toml", Reason: "bad \x1b[2J"}, {Subject: "b", Reason: "c"}},
			want:     want{message: "degraded: 2 reads failed\n  mise.x\\n::error::é.toml  bad \\x1b[2J\n  b                        c"},
		},
		{
			name:     "reads only",
			degraded: []report.Degradation{{Subject: "the resolved pipeline", Reason: "call failed (502)"}, {Subject: "the ref v1 of g/lib", Reason: "missing right"}},
			want:     want{message: "degraded: 2 reads failed\n  the resolved pipeline  call failed (502)\n  the ref v1 of g/lib    missing right"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{message: Degraded(tt.degraded)})
		})
	}
}

func TestPlural(t *testing.T) {
	t.Parallel()
	type want struct {
		text string
	}
	tests := []struct {
		name string
		n    int
		want want
	}{
		{name: "one", n: 1, want: want{text: "1 check"}},
		{name: "many", n: 3, want: want{text: "3 checks"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{text: Plural(tt.n, "check", "checks")})
		})
	}
}
