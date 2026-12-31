package finding

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

func TestFindingHasRefsFrom(t *testing.T) {
	t.Parallel()
	checks := []string{"workflow.run.script_injection"}
	tests := []struct {
		name    string
		finding Finding
		want    bool
	}{
		{name: "of the check", finding: Finding{Control: "workflow.run", Check: "script_injection", Refs: []string{"a"}}, want: true},
		{name: "without refs", finding: Finding{Control: "workflow.run", Check: "script_injection"}},
		{name: "of another check", finding: Finding{Control: "workflow.run", Check: "unverified_scripts", Refs: []string{"a"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.finding.HasRefsFrom(checks))
		})
	}
}

func TestPlaceCompare(t *testing.T) {
	t.Parallel()
	type want struct {
		order int
	}
	tests := []struct {
		name  string
		other Place
		want  want
	}{
		{name: "the same", other: Place{File: "b", Line: 2}},
		{name: "a file before", other: Place{File: "a", Line: 3}, want: want{order: 1}},
		{name: "a line after", other: Place{File: "b", Line: 3}, want: want{order: -1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.order, Place{File: "b", Line: 2}.Compare(tt.other))
		})
	}
}

func TestFindingWithTexts(t *testing.T) {
	t.Parallel()
	via := []Place{{File: "ci.yml", Line: 1}}
	type want struct {
		finding Finding
	}
	tests := []struct {
		name  string
		texts []Text
		want  want
	}{
		{name: "none", want: want{finding: Finding{Refs: []string{"x"}}}},
		{
			name:  "only the conditions they share",
			texts: []Text{{Ref: "a", Conditions: []string{"c", "d"}}, {Ref: "b", Conditions: []string{"d"}}},
			want: want{finding: Finding{
				Refs: []string{"a", "b"}, Conditions: []string{"d"}, Texts: []Text{{Ref: "a", Conditions: []string{"c", "d"}}, {Ref: "b", Conditions: []string{"d"}}},
			}},
		},
		{name: "one, sent twice", texts: []Text{{Ref: "a"}, {Ref: "a", Via: via}}, want: want{finding: Finding{Refs: []string{"a"}, Texts: []Text{{Ref: "a"}, {Ref: "a", Via: via}}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.finding, Finding{Refs: []string{"x"}}.WithTexts(tt.texts))
		})
	}
}

func TestAnyTool(t *testing.T) {
	t.Parallel()
	encoded, err := json.Marshal(AnyTool())
	require.NoError(t, err)
	assert.JSONEq(t, `{"tool": "*", "source": "", "project": "", "platforms": []}`, string(encoded))
}
