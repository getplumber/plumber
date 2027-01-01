package model

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

func node(t *testing.T, src string) *yaml.Node {
	t.Helper()
	if src == "" {
		return nil
	}
	var doc yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(src), &doc))
	return yamldoc.Resolve(doc.Content[0])
}

func TestParse(t *testing.T) {
	t.Parallel()
	var services strings.Builder
	for i := range 3200 {
		fmt.Fprintf(&services, "      s%d: {image: \"a:${{ matrix.v }}\"}\n", i)
	}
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
		{
			name: "reusable workflow",
			yaml: "jobs:\n  a:\n    uses: ./.github/workflows/b.yml\n  b:\n    uses: [x]\n",
			want: want{
				jobs:     []Job{{ID: "a", Plumber: JobFacts{Line: 2, UsesLine: 3}, Uses: "./.github/workflows/b.yml"}, {ID: "b", Plumber: JobFacts{Line: 4}}},
				problems: []yamldoc.Problem{{Line: 5, Message: "uses is a string"}},
				error:    assert.NoError,
			},
		},
		{
			name: "a matrix that copies more than the limit",
			yaml: "jobs:\n  a:\n    runs-on: ${{ matrix.a0 }}\n    strategy:\n      matrix:\n        os: " + list(250) + "\n        include:\n" + strings.Repeat("          - {b: x}\n", 801),
			want: want{error: func(t assert.TestingT, err error, _ ...any) bool {
				return assert.EqualError(t, err, "line 5: with the matrices of its jobs, "+yamldoc.ErrTooManyCopies.Error())
			}},
		}, {
			name: "images of a matrix over the limit",
			yaml: "jobs:\n  a:\n    strategy: {matrix: {v: " + list(64) + "}}\n    services:\n" + services.String(),
			want: want{error: func(t assert.TestingT, err error, _ ...any) bool {
				return assert.EqualError(t, err, "line 3129: with the matrices of its jobs, "+yamldoc.ErrTooManyCopies.Error())
			}},
		},
		{name: "no jobs", yaml: "on: push\n", want: want{jobs: []Job{}, error: assert.NoError}},
		{
			name: "container string",
			yaml: "jobs:\n  build:\n    container: node:latest\n",
			want: want{jobs: []Job{{ID: "build", Plumber: JobFacts{Line: 2}, Container: &Container{Image: "node:latest", Plumber: ContainerFacts{Line: 3}}}}, error: assert.NoError},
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
					{ID: "build", Plumber: JobFacts{Line: 2}, Container: &Container{Image: "node:22", Plumber: ContainerFacts{Line: 4}}, Steps: []Step{{Plumber: StepFacts{Line: 6}, Run: Scalar{Value: "echo", Line: 6}}, {Uses: "docker://alpine:3", Plumber: StepFacts{Line: 7}}}},
					{ID: "test", Plumber: JobFacts{Line: 8}, RunsOn: &RunsOn{Labels: []Scalar{{Value: "ubuntu-latest", Line: 9}}, Plumber: RunsOnFacts{OneText: true}}},
				},
				error: assert.NoError,
			},
		},
		{
			name: "services, and a job that may fail",
			yaml: `jobs:
  build:
    continue-on-error: true
    strategy:
      matrix:
        version: [27, 28]
    services:
      docker:
        image: docker:${{ matrix.version }}-dind
        env:
          DOCKER_TLS_CERTDIR: ""
        credentials: {username: me, password: x}
      db: postgres:18
      none:
        env: {}
`,
			want: want{
				jobs: []Job{{
					ID: "build", Plumber: JobFacts{Line: 2}, ContinueOnError: Scalar{Value: "true", Line: 3},
					Services: []Container{
						{Image: "docker:${{ matrix.version }}-dind", Plumber: ContainerFacts{Line: 9, Resolved: []string{"docker:27-dind", "docker:28-dind"}}, Env: map[string]Scalar{"DOCKER_TLS_CERTDIR": {Line: 11}},
							Credentials: map[string]Scalar{"username": {Value: "me", Line: 12}, "password": {Value: "x", Line: 12}},
						},
						{Image: "postgres:18", Plumber: ContainerFacts{Line: 13}},
					},
				}},
				error: assert.NoError,
			},
		},
		{name: "services that aren't a mapping", yaml: "jobs:\n  build:\n    services: [a]\n", want: want{jobs: []Job{{ID: "build", Plumber: JobFacts{Line: 2}}}, error: assert.NoError}},
		{
			name: "container object without image",
			yaml: "jobs:\n  build:\n    container:\n      env: {}\n",
			want: want{jobs: []Job{{ID: "build", Plumber: JobFacts{Line: 2}}}, error: assert.NoError},
		},
		{
			name: "alias",
			yaml: "x: &img node:20\njobs:\n  build:\n    container: *img\n",
			want: want{jobs: []Job{{ID: "build", Plumber: JobFacts{Line: 3}, Container: &Container{Image: "node:20", Plumber: ContainerFacts{Line: 1}}}}, error: assert.NoError},
		},
		{
			name: "null container",
			yaml: "jobs:\n  a:\n    container: ~\n  b:\n    container:\n      image: null\n",
			want: want{jobs: []Job{{ID: "a", Plumber: JobFacts{Line: 2}}, {ID: "b", Plumber: JobFacts{Line: 4}}}, error: assert.NoError},
		},
		{
			name: "merge key",
			yaml: "x: &base\n  container: node:20\njobs:\n  build:\n    <<: *base\n    runs-on: ubuntu-latest\n",
			want: want{jobs: []Job{{
				ID: "build", Plumber: JobFacts{Line: 4}, RunsOn: &RunsOn{Labels: []Scalar{{Value: "ubuntu-latest", Line: 6}}, Plumber: RunsOnFacts{OneText: true}}, Container: &Container{Image: "node:20", Plumber: ContainerFacts{Line: 2}},
			}}, error: assert.NoError},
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
				jobs: []Job{{ID: "build", Plumber: JobFacts{Line: 2}, Container: &Container{
					Image: "${{ matrix.image }}", Plumber: ContainerFacts{Line: 6, Resolved: []string{"node:22", "node:latest"}},
				}}},
				error: assert.NoError,
			},
		},
		{
			name: "wrong shapes",
			yaml: "jobs:\n  a: 1\n  b:\n    container: [x]\n    steps: {}\n  c:\n    steps:\n      - x\n      - uses: [y]\n",
			want: want{
				jobs: []Job{{ID: "a", Plumber: JobFacts{Line: 2}}, {ID: "b", Plumber: JobFacts{Line: 3}}, {ID: "c", Plumber: JobFacts{Line: 6}, Steps: []Step{{Plumber: StepFacts{Line: 9}}}}},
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
			want: want{error: assert.Error},
		},
		{
			name: "root not a mapping",
			yaml: "- a\n",
			want: want{error: assert.Error},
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
			assert.Equal(t, tt.want.problems, w.Plumber.Problems)
		})
	}
}

func TestParseFields(t *testing.T) {
	t.Parallel()
	type want struct {
		workflow *Workflow
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{
			name: "what the checks read, under GitHub's names",
			yaml: `name: CI
on: [push]
env: {A: a}
cache-mode: read
jobs:
  build:
    if: true
    env: {B: b}
    outputs: {c: d}
    cache-mode: write
    steps:
      - id: s
        if: failure()
        uses: acme/a@v1
        with: {ref: main}
        env: {E: e}
      - run: echo
`,
			want: want{workflow: &Workflow{
				Plumber: File{Path: "ci.yml"}, Name: "CI", On: On{"push": {Plumber: EventFacts{Line: 2}}}, Env: map[string]Scalar{"A": {Value: "a", Line: 3}}, CacheMode: &CacheMode{Value: "read", Line: 4},
				Jobs: []Job{{
					ID: "build", Plumber: JobFacts{Line: 6}, If: "true", Env: map[string]Scalar{"B": {Value: "b", Line: 8}}, Outputs: map[string]Scalar{"c": {Value: "d", Line: 9}},
					CacheMode: &CacheMode{Value: "write", Line: 10},
					Steps: []Step{
						{ID: "s", Plumber: StepFacts{Line: 14, LinesBefore: 2}, If: "failure()", Uses: "acme/a@v1", With: map[string]Scalar{"ref": {Value: "main", Line: 15}}, Env: map[string]Scalar{"E": {Value: "e", Line: 16}}},
						{Plumber: StepFacts{Line: 17}, Run: Scalar{Value: "echo", Line: 17}},
					},
				}},
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := Parse("ci.yml", []byte(tt.yaml))
			require.NoError(t, err)
			assert.Equal(t, tt.want.workflow, got)
		})
	}
}

func TestDefaults(t *testing.T) {
	t.Parallel()
	const jobs = "jobs:\n  a:\n    steps: [{run: ls}]\n"
	tests := []struct {
		name string
		yaml string
		want string
	}{
		{name: "nothing said", yaml: jobs},
		{name: "defaults without a value", yaml: "defaults:\n" + jobs},
		{name: "for the workflow", yaml: "defaults: {run: {working-directory: web}}\n" + jobs, want: "web"},
		{name: "for the job", yaml: "defaults: {run: {working-directory: web}}\n" + jobs + "    defaults: {run: {working-directory: app}}\n", want: "app"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w, err := Parse("ci.yml", []byte(tt.yaml))
			require.NoError(t, err)
			assert.Equal(t, tt.want, w.Jobs[0].Steps[0].Plumber.DefaultFolder)
		})
	}
}

func TestEnvironment(t *testing.T) {
	t.Parallel()
	type want struct {
		environment Scalar
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "none"},
		{name: "a name", yaml: "prod\n", want: want{environment: Scalar{Value: "prod", Line: 1}}},
		{name: "a mapping", yaml: "url: https://example.com\nname: prod\n", want: want{environment: Scalar{Value: "prod", Line: 2}}},
		{name: "a mapping without a name", yaml: "url: https://example.com\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.environment, environment(node(t, tt.yaml)))
		})
	}
}

func TestConditions(t *testing.T) {
	t.Parallel()
	type want struct {
		conditions []string
	}
	tests := []struct {
		name string
		ifs  []string
		want want
	}{
		{name: "the ones that are set", ifs: []string{"a", "", "b"}, want: want{conditions: []string{"a", "b"}}},
		{name: "none", ifs: []string{""}, want: want{conditions: []string{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.conditions, Conditions(tt.ifs...))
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
		yaml string
		want want
	}{
		{name: "no container, no step", yaml: "test:\n  runs-on: ubuntu-latest\n", want: want{job: Job{
			ID: "test", Plumber: JobFacts{Line: 1}, RunsOn: &RunsOn{Labels: []Scalar{{Value: "ubuntu-latest", Line: 2}}, Plumber: RunsOnFacts{OneText: true}},
		}}},
		{name: "the jobs it needs", yaml: "b:\n  needs: [a, c]\n", want: want{job: Job{ID: "b", Plumber: JobFacts{Line: 1}, Needs: []string{"a", "c"}}}},
		{
			name: "container and steps",
			yaml: "build:\n  container:\n    image: node:22\n  steps:\n    - run: echo\n    - uses: docker://alpine:3\n",
			want: want{job: Job{
				ID: "build", Plumber: JobFacts{Line: 1}, Container: &Container{Image: "node:22", Plumber: ContainerFacts{Line: 3}},
				Steps: []Step{{Plumber: StepFacts{Line: 5}, Run: Scalar{Value: "echo", Line: 5}}, {Uses: "docker://alpine:3", Plumber: StepFacts{Line: 6}}},
			}},
		},
		{
			name: "container resolved with the matrix",
			yaml: "build:\n  strategy:\n    matrix:\n      v: [22, 20]\n  container: node:${{ matrix.v }}\n",
			want: want{job: Job{ID: "build", Plumber: JobFacts{Line: 1}, Container: &Container{
				Image: "node:${{ matrix.v }}", Plumber: ContainerFacts{Line: 5, Resolved: []string{"node:20", "node:22"}},
			}}},
		},
		{
			name: "not a mapping",
			yaml: "a: 1\n",
			want: want{job: Job{ID: "a", Plumber: JobFacts{Line: 1}}, problems: []yamldoc.Problem{{Line: 1, Message: "job a is a mapping"}}},
		},
		{
			name: "steps not a sequence",
			yaml: "b:\n  steps: {}\n",
			want: want{job: Job{ID: "b", Plumber: JobFacts{Line: 1}}, problems: []yamldoc.Problem{{Line: 2, Message: "the steps of job b are a sequence"}}},
		},
		{
			name: "step not a mapping, uses not a string",
			yaml: "c:\n  steps:\n    - x\n    - uses: [y]\n",
			want: want{
				job: Job{ID: "c", Plumber: JobFacts{Line: 1}, Steps: []Step{{Plumber: StepFacts{Line: 4}}}},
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
			got := w.job(m.Content[0], yamldoc.Resolve(m.Content[1]), labelLists{})
			assert.Equal(t, tt.want.job, got)
			assert.Equal(t, tt.want.problems, w.Plumber.Problems)
		})
	}
}

func TestContainerReferences(t *testing.T) {
	t.Parallel()
	type want struct {
		references []string
	}
	tests := []struct {
		name      string
		container Container
		want      want
	}{
		{name: "as written", container: Container{Image: "a"}, want: want{references: []string{"a"}}},
		{name: "from the matrix", container: Container{Image: "${{ matrix.i }}", Plumber: ContainerFacts{Resolved: []string{"a", "b"}}}, want: want{references: []string{"a", "b"}}},
		{name: "empty"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.references, tt.container.References())
		})
	}
}

func TestWorkflowContainer(t *testing.T) {
	t.Parallel()
	type want struct {
		container *Container
		problems  []yamldoc.Problem
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "no container"},
		{name: "string", yaml: "node:latest\n", want: want{container: &Container{Image: "node:latest", Plumber: ContainerFacts{Line: 1}}}},
		{name: "mapping with an image", yaml: "env: {}\nimage: node:22\n", want: want{container: &Container{Image: "node:22", Plumber: ContainerFacts{Line: 2}, Env: map[string]Scalar{}}}},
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
			assert.Equal(t, tt.want.container, w.container(node(t, tt.yaml), nil))
			assert.Equal(t, tt.want.problems, w.Plumber.Problems)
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
		lines []int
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
				w.Plumber.problem(&yaml.Node{Line: line}, "m")
			}
			assert.Equal(t, tt.want.problems, w.Plumber.Problems)
		})
	}
}

func TestJobContainers(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		job  Job
		want []Container
	}{
		{name: "none"},
		{name: "services", job: Job{Services: []Container{{Image: "db"}}}, want: []Container{{Image: "db"}}},
		{name: "the job's container first", job: Job{Container: &Container{Image: "go"}, Services: []Container{{Image: "db"}}}, want: []Container{{Image: "go"}, {Image: "db"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.job.Containers())
		})
	}
}

func TestStepScript(t *testing.T) {
	t.Parallel()
	script := Scalar{Value: "js", Line: 4}
	type want struct {
		script       Scalar
		isJavaScript bool
	}
	tests := []struct {
		name string
		step Step
		want want
	}{
		{name: "a shell script", step: Step{Run: script}, want: want{script: script}},
		{name: "github-script, in another case", step: Step{Uses: "Actions/GitHub-Script@v8", With: map[string]Scalar{"Script": script}}, want: want{script: script, isJavaScript: true}},
		{name: "another action", step: Step{Uses: "acme/github-script@v8", With: map[string]Scalar{"script": script}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got want
			got.script, got.isJavaScript = tt.step.Script()
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestWorkflowStartEvents(t *testing.T) {
	t.Parallel()
	type want struct {
		events []string
	}
	tests := []struct {
		name string
		on   On
		want want
	}{
		{name: "without workflow_call", on: On{"push": {}, "workflow_call": {}}, want: want{events: []string{"push"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w := Workflow{On: tt.on}
			assert.Equal(t, tt.want.events, w.StartEvents())
		})
	}
}

func TestStepUsesAction(t *testing.T) {
	t.Parallel()
	type want struct {
		uses bool
	}
	tests := []struct {
		name string
		uses string
		want want
	}{
		{name: "whatever its case and version", uses: "Actions/Checkout@v6", want: want{uses: true}},
		{name: "another action", uses: "acme/checkout@v6"},
		{name: "a script"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.uses, Step{Uses: tt.uses}.UsesAction(CheckoutAction))
		})
	}
}
