package stranger

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/shell"
)

func TestStepOf(t *testing.T) {
	t.Parallel()
	later := []document.Range{{From: 5, To: 6}}
	tests := []struct {
		name string
		step model.Step
		want Step
	}{
		{
			name: "a script",
			step: model.Step{Run: model.Scalar{Value: "npm ci\nmake ${{ inputs.x }} ${{ runner.temp }}"}, Env: map[string]model.Scalar{"A": {Value: "1"}}, WorkingDirectory: "${{ github.workspace }}/app", If: "github.event_name == 'push'", Plumber: model.StepFacts{Line: 4}},
			want: Step{
				Inputs: map[string]string{}, Env: map[string]string{"A": "1"}, Folder: ".", Parsed: true,
				Commands: []shell.Command{
					{Text: "npm ci", Folder: "app", Into: "app", Paths: []string{}},
					{Text: "make ${E_inputs_x} ${RUNNER_TEMP}", Folder: "app", Into: "app", Paths: []string{}},
				},
				File: "ci.yml", Line: 4, Index: 2, Until: 3, Later: later,
				Conditions: []Condition{{Text: "github.event_name == 'push'", Excludes: []string{"issues"}, Always: []string{}}},
			},
		},
		{
			name: "an action",
			step: model.Step{Uses: "acme/x@v1", With: map[string]model.Scalar{"Path": {Value: "dist"}}},
			want: Step{Uses: "acme/x@v1", Inputs: map[string]string{"path": "dist"}, Env: map[string]string{}, Folder: "dist", Commands: []shell.Command{}, Parsed: true, File: "ci.yml", Index: 2, Until: 3, Later: later, Conditions: []Condition{}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, StepOf(document.PlacedStep{Step: tt.step, File: "ci.yml", Index: 2, Until: 3, Later: later}, []Event{{Key: "issues", Name: "issues"}}))
		})
	}
}

func TestNext(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		next []document.PlacedStep
		want []string
	}{
		{name: "none", want: []string{}},
		{name: "each step with its file", next: []document.PlacedStep{{File: "a.yml"}, {File: "b.yml"}}, want: []string{"a.yml", "b.yml"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := []string{}
			for _, s := range Next(tt.next, nil) {
				got = append(got, s.File)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}
