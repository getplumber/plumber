package finding

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSort(t *testing.T) {
	t.Parallel()
	type want struct {
		findings []Finding
	}
	tests := []struct {
		name     string
		findings []Finding
		want     want
	}{
		{name: "empty", findings: []Finding{}, want: want{findings: []Finding{}}},
		{
			name:     "by file",
			findings: []Finding{{File: "b.yml", Line: 1}, {File: "a.yml", Line: 9}},
			want:     want{findings: []Finding{{File: "a.yml", Line: 9}, {File: "b.yml", Line: 1}}},
		},
		{
			name:     "then by line",
			findings: []Finding{{File: "a.yml", Line: 9, Code: "ISSUE-102"}, {File: "a.yml", Line: 2, Code: "ISSUE-103"}},
			want:     want{findings: []Finding{{File: "a.yml", Line: 2, Code: "ISSUE-103"}, {File: "a.yml", Line: 9, Code: "ISSUE-102"}}},
		},
		{
			name:     "then by code",
			findings: []Finding{{Line: 9, Code: "ISSUE-103", Job: "a"}, {Line: 9, Code: "ISSUE-102", Job: "z"}},
			want:     want{findings: []Finding{{Line: 9, Code: "ISSUE-102", Job: "z"}, {Line: 9, Code: "ISSUE-103", Job: "a"}}},
		},
		{
			name:     "then by job",
			findings: []Finding{{Code: "ISSUE-102", Job: "z", Image: "a"}, {Code: "ISSUE-102", Job: "a", Image: "z"}},
			want:     want{findings: []Finding{{Code: "ISSUE-102", Job: "a", Image: "z"}, {Code: "ISSUE-102", Job: "z", Image: "a"}}},
		},
		{
			name:     "then by image",
			findings: []Finding{{Job: "a", Image: "nginx"}, {Job: "a", Image: "alpine"}},
			want:     want{findings: []Finding{{Job: "a", Image: "alpine"}, {Job: "a", Image: "nginx"}}},
		},
		{
			name: "every key at once",
			findings: []Finding{
				{File: "b.yml", Line: 1, Code: "ISSUE-102"},
				{File: "a.yml", Line: 9, Code: "ISSUE-103"},
				{File: "a.yml", Line: 9, Code: "ISSUE-102", Job: "z"},
				{File: "a.yml", Line: 9, Code: "ISSUE-102", Job: "a"},
				{File: "a.yml", Line: 2, Code: "ISSUE-103"},
			},
			want: want{findings: []Finding{
				{File: "a.yml", Line: 2, Code: "ISSUE-103"},
				{File: "a.yml", Line: 9, Code: "ISSUE-102", Job: "a"},
				{File: "a.yml", Line: 9, Code: "ISSUE-102", Job: "z"},
				{File: "a.yml", Line: 9, Code: "ISSUE-103"},
				{File: "b.yml", Line: 1, Code: "ISSUE-102"},
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := slices.Clone(tt.findings)
			Sort(got)
			assert.Equal(t, tt.want.findings, got)
		})
	}
}
