package score

import (
	"slices"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/config"
	"github.com/getplumber/plumber/v1/internal/config/control"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/report"
)

func path(grade config.Grade, goals int) finding.Path {
	p := finding.Path{Grade: grade}
	for i := range goals {
		p.Steps = append(p.Steps, finding.Step{Kind: "goal", Text: strconv.Itoa(i)})
	}
	return p
}

func TestOf(t *testing.T) {
	t.Parallel()
	weaknesses := func(n int) []finding.Finding { return make([]finding.Finding, n) }
	conventions := func(n int) []finding.Finding { return slices.Repeat([]finding.Finding{{Convention: true}}, n) }
	tests := []struct {
		name     string
		findings []finding.Finding
		paths    []finding.Path
		want     report.Score
	}{
		{name: "nothing", want: report.Score{Grade: "A", Points: 100}},
		{name: "a convention", findings: conventions(1), want: report.Score{Grade: "A", Points: 99}},
		{name: "many conventions", findings: conventions(40), want: report.Score{Grade: "A", Points: 90}},
		{name: "a weakness", findings: weaknesses(1), want: report.Score{Grade: "B", Points: 89}},
		{name: "ten weaknesses", findings: weaknesses(10), want: report.Score{Grade: "B", Points: 81}},
		{name: "many weaknesses", findings: weaknesses(1000), want: report.Score{Grade: "B", Points: 72}},
		{name: "a weakness and conventions", findings: slices.Concat(weaknesses(1), conventions(10)), want: report.Score{Grade: "B", Points: 87}},
		{name: "an exposure of one secret", findings: weaknesses(1), paths: []finding.Path{path("C", 1)}, want: report.Score{Grade: "C", Points: 70}},
		{name: "an exposure of five secrets", findings: weaknesses(1), paths: []finding.Path{path("C", 5)}, want: report.Score{Grade: "C", Points: 61}},
		{name: "an exposure of the repository", findings: weaknesses(1), paths: []finding.Path{{Grade: "C", Whole: true}}, want: report.Score{Grade: "C", Points: 61}},
		{name: "ten exposures of the repository", findings: weaknesses(10), paths: slices.Repeat([]finding.Path{{Grade: "C", Whole: true}}, 10), want: report.Score{Grade: "C", Points: 54}},
		{name: "a D and exposures", findings: weaknesses(2), paths: []finding.Path{path("C", 5), path("D", 1), path("C", 5)}, want: report.Score{Grade: "D", Points: 50}},
		{name: "the worst", findings: weaknesses(100000), paths: slices.Repeat([]finding.Path{{Grade: "E", Whole: true}}, 100000), want: report.Score{Grade: "E", Points: 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := Of(tt.findings, tt.paths)
			assert.Equal(t, tt.want, got)
			assert.Equal(t, got.Grade, config.GradeOf(got.Points))
		})
	}
}

func TestSetSeverities(t *testing.T) {
	t.Parallel()
	link := func(line int) []finding.Step {
		return []finding.Step{{Kind: "entry", File: "a.yml", Line: 9}, {Kind: "link", Code: "X-1", File: "a.yml", Line: line}, {Kind: "link", Code: "X-3"}}
	}
	at := func(grade config.Grade, line int) finding.Path { return finding.Path{Grade: grade, Steps: link(line)} }
	also := func(s finding.Source) []finding.Path { return []finding.Path{{Grade: "D", Also: []finding.Source{s}}} }
	found := finding.Finding{Code: "X-1", File: "a.yml", Line: 1}
	setting := finding.Finding{Code: "X-3", Refs: []string{"TOKEN"}}
	tests := []struct {
		name    string
		finding finding.Finding
		paths   []finding.Path
		want    string
	}{
		{name: "on an E path", finding: found, paths: []finding.Path{at("E", 1)}, want: control.SeverityCritical},
		{name: "on a D path", finding: found, paths: []finding.Path{at("D", 1)}, want: control.SeverityHigh},
		{name: "on an exposure", finding: found, paths: []finding.Path{at("C", 1)}, want: control.SeverityMedium},
		{name: "on several paths", finding: found, paths: []finding.Path{at("C", 1), at("E", 1), at("D", 1)}, want: control.SeverityCritical},
		{name: "on another line", finding: found, paths: []finding.Path{at("E", 2)}, want: control.SeverityLow},
		{name: "another code on the line", finding: finding.Finding{Code: "X-2", File: "a.yml", Line: 1}, paths: []finding.Path{at("E", 1)}, want: control.SeverityLow},
		{name: "a convention", finding: finding.Finding{Code: "X-1", Convention: true}, want: control.SeverityInfo},
		{name: "a convention on a path", finding: finding.Finding{Code: "X-1", File: "a.yml", Line: 1, Convention: true}, paths: []finding.Path{at("C", 1)}, want: control.SeverityMedium},
		{name: "another line that starts the path", finding: found, paths: also(finding.Source{Code: "X-1", File: "a.yml", Line: 1}), want: control.SeverityHigh},
		{name: "a setting", finding: setting, paths: also(finding.Source{Code: "X-3", Refs: []string{"KEY", "TOKEN"}}), want: control.SeverityHigh},
		{name: "another setting", finding: setting, paths: also(finding.Source{Code: "X-3", Refs: []string{"KEY"}}), want: control.SeverityLow},
		{name: "a step that names no file", finding: setting, paths: []finding.Path{at("E", 1)}, want: control.SeverityLow},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := []finding.Finding{tt.finding}
			SetSeverities(got, tt.paths)
			assert.Equal(t, tt.want, got[0].Severity)
		})
	}
}

func TestMeaning(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for _, grade := range []config.Grade{config.GradeA, config.GradeB, config.GradeC, config.GradeD, config.GradeE} {
		text := Meaning(grade)
		assert.NotEmpty(t, text)
		assert.False(t, seen[text], grade)
		seen[text] = true
	}
}
