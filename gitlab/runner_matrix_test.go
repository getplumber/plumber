package gitlab

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/getplumber/plumber/internal/ir"
	"gopkg.in/yaml.v2"
)

// TestRunnerMatrix pins the runner of each parallel:matrix job: the matrix variables a tag
// reads written in (both the $VAR and the ${VAR} forms), identical runners listed once,
// another variable kept, and nothing when the tags read no matrix variable.
func TestRunnerMatrix(t *testing.T) {
	tests := map[string]struct {
		tags     []string
		parallel string
		want     []ir.RunnerCombination
	}{
		"one variable": {
			tags:     []string{"$RUNNER"},
			parallel: "matrix:\n  - RUNNER: [corp-b, corp-a]\n    PROVIDER: [aws, gcp]\n",
			want: []ir.RunnerCombination{
				{Matrix: map[string]string{"RUNNER": "corp-a"}, Labels: []ir.RunnerLabel{{Label: "corp-a"}}},
				{Matrix: map[string]string{"RUNNER": "corp-b"}, Labels: []ir.RunnerLabel{{Label: "corp-b"}}},
			},
		},
		"braces, a literal tag and another variable": {
			tags:     []string{"linux", "pool-${SIZE}", "$POOL"},
			parallel: "matrix:\n  - SIZE: large\n",
			want: []ir.RunnerCombination{
				{Matrix: map[string]string{"SIZE": "large"}, Labels: []ir.RunnerLabel{
					{Label: "linux"}, {Label: "pool-large"}, {Label: "$POOL", Expression: true},
				}},
			},
		},
		"percent form": {
			tags:     []string{"%RUNNER%", "%OTHER%"},
			parallel: "matrix:\n  - RUNNER: corp-a\n",
			want: []ir.RunnerCombination{
				{Matrix: map[string]string{"RUNNER": "corp-a"}, Labels: []ir.RunnerLabel{
					{Label: "corp-a"}, {Label: "%OTHER%", Expression: true},
				}},
			},
		},
		"several entries": {
			tags:     []string{"$RUNNER"},
			parallel: "matrix:\n  - RUNNER: corp-a\n  - RUNNER: [corp-a, saas-linux-small-amd64]\n",
			want: []ir.RunnerCombination{
				{Matrix: map[string]string{"RUNNER": "corp-a"}, Labels: []ir.RunnerLabel{{Label: "corp-a"}}},
				{Matrix: map[string]string{"RUNNER": "saas-linux-small-amd64"}, Labels: []ir.RunnerLabel{{Label: "saas-linux-small-amd64"}}},
			},
		},
		"tags read no matrix variable": {
			tags:     []string{"corp", "$OTHER"},
			parallel: "matrix:\n  - RUNNER: [corp-a]\n",
		},
		"no matrix": {
			tags:     []string{"$RUNNER"},
			parallel: "3\n",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			var parallel any
			if err := yaml.Unmarshal([]byte(tc.parallel), &parallel); err != nil {
				t.Fatal(err)
			}
			if got := runnerMatrix(tc.tags, parallel); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

// TestRunnerMatrixCap pins both bounds: 64 distinct runners are listed and 65 are not, and
// a matrix running more jobs than GitLab allows (2 runners crossed with 101 values of a
// variable the tags do not read) is not read at all.
func TestRunnerMatrixCap(t *testing.T) {
	list := func(prefix string, n int) string {
		values := make([]string, n)
		for i := range values {
			values[i] = fmt.Sprintf("%s-%d", prefix, i)
		}
		return "[" + strings.Join(values, ", ") + "]"
	}
	tests := map[string]struct {
		matrix string
		want   int
	}{
		"64 runners":    {"RUNNER: " + list("runner", maxRunnerCombinations), maxRunnerCombinations},
		"65 runners":    {"RUNNER: " + list("runner", maxRunnerCombinations+1), 0},
		"over 200 jobs": {"RUNNER: [corp-a, corp-b]\n    SHARD: " + list("shard", maxRunnerMatrixJobs/2+1), 0},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			var parallel any
			if err := yaml.Unmarshal([]byte("matrix:\n  - "+tc.matrix+"\n"), &parallel); err != nil {
				t.Fatal(err)
			}
			if got := len(runnerMatrix([]string{"$RUNNER"}, parallel)); got != tc.want {
				t.Errorf("lists %d runners, want %d", got, tc.want)
			}
		})
	}
}
