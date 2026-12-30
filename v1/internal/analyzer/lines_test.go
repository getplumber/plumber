package analyzer

import (
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/finding"
)

func TestLinesOf(t *testing.T) {
	t.Parallel()
	files := fstest.MapFS{"a.yml": {Data: []byte("one\r\ntwo\nthree")}, "breaks.yml": {Data: []byte("a\u2028b\u0085c\rd")}, "mise.toml": {Data: []byte("a\u2028b\nc")}}
	tests := []struct {
		name     string
		findings []finding.Finding
		paths    []finding.Path
		want     map[finding.Place]string
	}{
		{name: "nothing", want: map[finding.Place]string{}},
		{name: "a finding", findings: []finding.Finding{{File: "a.yml", Line: 1}}, want: map[finding.Place]string{{File: "a.yml", Line: 1}: "one"}},
		{name: "the steps of a path", paths: []finding.Path{{Steps: []finding.Step{{File: "a.yml", Line: 2}, {File: "a.yml", Line: 3}}}}, want: map[finding.Place]string{{File: "a.yml", Line: 2}: "two", {File: "a.yml", Line: 3}: "three"}},
		{name: "every line break of YAML", findings: []finding.Finding{{File: "breaks.yml", Line: 4}}, want: map[finding.Place]string{{File: "breaks.yml", Line: 4}: "d"}},
		{name: "the line breaks of TOML", findings: []finding.Finding{{File: "mise.toml", Line: 2}}, want: map[finding.Place]string{{File: "mise.toml", Line: 2}: "c"}},
		{
			name:     "a setting, a line that doesn't exist and files that aren't read",
			findings: []finding.Finding{{}, {File: "a.yml"}, {File: "a.yml", Line: 9}, {File: "b.yml", Line: 1}, {File: "https://github.com/o/r/blob/v1/a.yml", Line: 1}},
			want:     map[finding.Place]string{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, linesOf(files, tt.findings, tt.paths))
		})
	}
}
