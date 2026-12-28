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
			findings: []Finding{{File: "a.yml", Line: 9, Code: "GH-WORKFLOW-CONTAINER-1"}, {File: "a.yml", Line: 2, Code: "GH-WORKFLOW-CONTAINER-2"}},
			want:     want{findings: []Finding{{File: "a.yml", Line: 2, Code: "GH-WORKFLOW-CONTAINER-2"}, {File: "a.yml", Line: 9, Code: "GH-WORKFLOW-CONTAINER-1"}}},
		},
		{
			name:     "then by code",
			findings: []Finding{{Line: 9, Code: "GH-WORKFLOW-CONTAINER-2", Job: "a"}, {Line: 9, Code: "GH-WORKFLOW-CONTAINER-1", Job: "z"}},
			want:     want{findings: []Finding{{Line: 9, Code: "GH-WORKFLOW-CONTAINER-1", Job: "z"}, {Line: 9, Code: "GH-WORKFLOW-CONTAINER-2", Job: "a"}}},
		},
		{
			name:     "then by job",
			findings: []Finding{{Code: "GH-WORKFLOW-CONTAINER-1", Job: "z", Image: "a"}, {Code: "GH-WORKFLOW-CONTAINER-1", Job: "a", Image: "z"}},
			want:     want{findings: []Finding{{Code: "GH-WORKFLOW-CONTAINER-1", Job: "a", Image: "z"}, {Code: "GH-WORKFLOW-CONTAINER-1", Job: "z", Image: "a"}}},
		},
		{
			name:     "then by image",
			findings: []Finding{{Job: "a", Image: "nginx"}, {Job: "a", Image: "alpine"}},
			want:     want{findings: []Finding{{Job: "a", Image: "alpine"}, {Job: "a", Image: "nginx"}}},
		},
		{
			name: "every key at once",
			findings: []Finding{
				{File: "b.yml", Line: 1, Code: "GH-WORKFLOW-CONTAINER-1"},
				{File: "a.yml", Line: 9, Code: "GH-WORKFLOW-CONTAINER-2"},
				{File: "a.yml", Line: 9, Code: "GH-WORKFLOW-CONTAINER-1", Job: "z"},
				{File: "a.yml", Line: 9, Code: "GH-WORKFLOW-CONTAINER-1", Job: "a"},
				{File: "a.yml", Line: 2, Code: "GH-WORKFLOW-CONTAINER-2"},
			},
			want: want{findings: []Finding{
				{File: "a.yml", Line: 2, Code: "GH-WORKFLOW-CONTAINER-2"},
				{File: "a.yml", Line: 9, Code: "GH-WORKFLOW-CONTAINER-1", Job: "a"},
				{File: "a.yml", Line: 9, Code: "GH-WORKFLOW-CONTAINER-1", Job: "z"},
				{File: "a.yml", Line: 9, Code: "GH-WORKFLOW-CONTAINER-2"},
				{File: "b.yml", Line: 1, Code: "GH-WORKFLOW-CONTAINER-1"},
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
