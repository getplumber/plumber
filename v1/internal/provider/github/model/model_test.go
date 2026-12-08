package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/provider/yamldoc"
)

// node returns the root node of the YAML document src, or nil when src is
// empty.
func node(t *testing.T, src string) *yaml.Node {
	t.Helper()
	if src == "" {
		return nil
	}
	var doc yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(src), &doc))
	return yamldoc.Resolve(doc.Content[0])
}

// value has no test of its own: it is a one-line alias of yamldoc.Value,
// which internal/provider/yamldoc tests.

func TestParse(t *testing.T) {
	t.Parallel()
	type want struct {
		jobs     []Job
		problems []yamldoc.Problem
		error    assert.ErrorAssertionFunc
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "empty", yaml: "", want: want{jobs: []Job{}, error: assert.NoError}},
		{name: "invalid YAML", yaml: "jobs: [\n", want: want{error: assert.Error}},
		{name: "no jobs", yaml: "on: push\n", want: want{jobs: []Job{}, error: assert.NoError}},
		{
			name: "container string",
			yaml: "jobs:\n  build:\n    container: node:latest\n",
			want: want{jobs: []Job{{ID: "build", Line: 2, Container: &Image{Ref: "node:latest", Line: 3}}}, error: assert.NoError},
		},
		{
			name: "container object and steps",
			yaml: `jobs:
  build:
    container:
      image: node:22
    steps:
      - run: echo
      - uses: docker://alpine:3
  test:
    runs-on: ubuntu-latest
`,
			want: want{
				jobs: []Job{
					{ID: "build", Line: 2, Container: &Image{Ref: "node:22", Line: 4}, Steps: []Step{{Line: 6}, {Uses: "docker://alpine:3", Line: 7}}},
					{ID: "test", Line: 8},
				},
				error: assert.NoError,
			},
		},
		{
			name: "container object without image",
			yaml: "jobs:\n  build:\n    container:\n      env: {}\n",
			want: want{jobs: []Job{{ID: "build", Line: 2}}, error: assert.NoError},
		},
		{
			name: "alias",
			yaml: "x: &img node:20\njobs:\n  build:\n    container: *img\n",
			want: want{jobs: []Job{{ID: "build", Line: 3, Container: &Image{Ref: "node:20", Line: 1}}}, error: assert.NoError},
		},
		{
			name: "null container",
			yaml: "jobs:\n  a:\n    container: ~\n  b:\n    container:\n      image: null\n",
			want: want{jobs: []Job{{ID: "a", Line: 2}, {ID: "b", Line: 4}}, error: assert.NoError},
		},
		{
			name: "merge key",
			yaml: "x: &base\n  container: node:20\njobs:\n  build:\n    <<: *base\n    runs-on: ubuntu-latest\n",
			want: want{jobs: []Job{{ID: "build", Line: 4, Container: &Image{Ref: "node:20", Line: 2}}}, error: assert.NoError},
		},
		{
			name: "matrix container",
			yaml: `jobs:
  build:
    strategy:
      matrix:
        image: ["node:latest", "node:22"]
    container: ${{ matrix.image }}
`,
			want: want{
				jobs: []Job{{ID: "build", Line: 2, Container: &Image{
					Ref: "${{ matrix.image }}", Line: 6, Resolved: []string{"node:22", "node:latest"},
				}}},
				error: assert.NoError,
			},
		},
		{
			name: "wrong shapes",
			yaml: "jobs:\n  a: 1\n  b:\n    container: [x]\n    steps: {}\n  c:\n    steps:\n      - x\n      - uses: [y]\n",
			want: want{
				jobs: []Job{{ID: "a", Line: 2}, {ID: "b", Line: 3}, {ID: "c", Line: 6, Steps: []Step{{Line: 9}}}},
				problems: []yamldoc.Problem{
					{Line: 2, Message: "job a is a mapping"},
					{Line: 4, Message: "a container image is a string"},
					{Line: 5, Message: "the steps of job b are a sequence"},
					{Line: 8, Message: "a step of job c is a mapping"},
					{Line: 9, Message: "uses is a string"},
				},
				error: assert.NoError,
			},
		},
		{
			name: "jobs not a mapping",
			yaml: "jobs: []\n",
			want: want{jobs: []Job{}, problems: []yamldoc.Problem{{Line: 1, Message: "jobs is a mapping"}}, error: assert.NoError},
		},
		{
			name: "root not a mapping",
			yaml: "- a\n",
			want: want{jobs: []Job{}, problems: []yamldoc.Problem{{Line: 1, Message: "a workflow is a mapping"}}, error: assert.NoError},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w, err := Parse(".github/workflows/ci.yml", []byte(tt.yaml))
			tt.want.error(t, err)
			if err != nil {
				return
			}
			assert.Equal(t, tt.want.jobs, w.Jobs)
			assert.Equal(t, tt.want.problems, w.Problems)
		})
	}
}

func TestWorkflowJob(t *testing.T) {
	t.Parallel()
	type want struct {
		job      Job
		problems []yamldoc.Problem
	}
	tests := []struct {
		name string
		yaml string // a mapping with the job as its only key
		want want
	}{
		{name: "no container, no step", yaml: "test:\n  runs-on: ubuntu-latest\n", want: want{job: Job{ID: "test", Line: 1}}},
		{
			name: "container and steps",
			yaml: "build:\n  container:\n    image: node:22\n  steps:\n    - run: echo\n    - uses: docker://alpine:3\n",
			want: want{job: Job{
				ID: "build", Line: 1, Container: &Image{Ref: "node:22", Line: 3},
				Steps: []Step{{Line: 5}, {Uses: "docker://alpine:3", Line: 6}},
			}},
		},
		{
			name: "container resolved with the matrix",
			yaml: "build:\n  strategy:\n    matrix:\n      v: [22, 20]\n  container: node:${{ matrix.v }}\n",
			want: want{job: Job{ID: "build", Line: 1, Container: &Image{
				Ref: "node:${{ matrix.v }}", Line: 5, Resolved: []string{"node:20", "node:22"},
			}}},
		},
		{
			name: "not a mapping",
			yaml: "a: 1\n",
			want: want{job: Job{ID: "a", Line: 1}, problems: []yamldoc.Problem{{Line: 1, Message: "job a is a mapping"}}},
		},
		{
			name: "steps not a sequence",
			yaml: "b:\n  steps: {}\n",
			want: want{job: Job{ID: "b", Line: 1}, problems: []yamldoc.Problem{{Line: 2, Message: "the steps of job b are a sequence"}}},
		},
		{
			name: "step not a mapping, uses not a string",
			yaml: "c:\n  steps:\n    - x\n    - uses: [y]\n",
			want: want{
				job: Job{ID: "c", Line: 1, Steps: []Step{{Line: 4}}},
				problems: []yamldoc.Problem{
					{Line: 3, Message: "a step of job c is a mapping"},
					{Line: 4, Message: "uses is a string"},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			m := node(t, tt.yaml)
			w := &Workflow{}
			got := w.job(m.Content[0], yamldoc.Resolve(m.Content[1]))
			assert.Equal(t, tt.want.job, got)
			assert.Equal(t, tt.want.problems, w.Problems)
		})
	}
}

func TestWorkflowContainer(t *testing.T) {
	t.Parallel()
	type want struct {
		image    *Image
		problems []yamldoc.Problem
	}
	tests := []struct {
		name string
		yaml string // the value of container; empty for a job without one
		want want
	}{
		{name: "no container"},
		{name: "string", yaml: "node:latest\n", want: want{image: &Image{Ref: "node:latest", Line: 1}}},
		{name: "mapping with an image", yaml: "env: {}\nimage: node:22\n", want: want{image: &Image{Ref: "node:22", Line: 2}}},
		{name: "mapping without an image", yaml: "env: {}\n"},
		{name: "mapping with a null image", yaml: "image: ~\n"},
		{name: "sequence", yaml: "[x]\n", want: want{problems: []yamldoc.Problem{{Line: 1, Message: "a container image is a string"}}}},
		{
			name: "image that is no string",
			yaml: "image:\n  - x\n",
			want: want{problems: []yamldoc.Problem{{Line: 2, Message: "a container image is a string"}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w := &Workflow{}
			assert.Equal(t, tt.want.image, w.container(node(t, tt.yaml)))
			assert.Equal(t, tt.want.problems, w.Problems)
		})
	}
}

func TestWorkflowProblem(t *testing.T) {
	t.Parallel()
	type want struct {
		problems []yamldoc.Problem
	}
	tests := []struct {
		name  string
		lines []int // line of the node of each call
		want  want
	}{
		{
			name:  "the line of the node and the message",
			lines: []int{3},
			want:  want{problems: []yamldoc.Problem{{Line: 3, Message: "m"}}},
		},
		{
			name:  "in the order of the calls",
			lines: []int{7, 3},
			want:  want{problems: []yamldoc.Problem{{Line: 7, Message: "m"}, {Line: 3, Message: "m"}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w := &Workflow{}
			for _, line := range tt.lines {
				w.problem(&yaml.Node{Line: line}, "m")
			}
			assert.Equal(t, tt.want.problems, w.Problems)
		})
	}
}
