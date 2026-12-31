package model

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestConfigVariables(t *testing.T) {
	t.Parallel()
	type want struct {
		vars map[string]Variable
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "none", yaml: "", want: want{}},
		{name: "not a mapping", yaml: "[a]", want: want{}},
		{
			name: "scalars, value mappings, expand false",
			yaml: "A: a\nB: 2\nC:\n  value: c\n  description: d\nD:\n  value: $X\n  expand: false\nE: null\nF:\n  description: d\nG: [x]\n",
			want: want{vars: map[string]Variable{
				"A": {Value: "a", Plumber: VariableFacts{File: "v.yml", Line: 1}},
				"B": {Value: "2", Plumber: VariableFacts{File: "v.yml", Line: 2}},
				"C": {Value: "c", Plumber: VariableFacts{File: "v.yml", Line: 3}},
				"D": {Value: "$X", Raw: true, Plumber: VariableFacts{File: "v.yml", Line: 6}},
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := &Config{files: map[*yaml.Node]string{}}
			assert.Equal(t, tt.want.vars, c.variables(ref{node(t, tt.yaml), "v.yml"}))
		})
	}
}

func TestConfigExpand(t *testing.T) {
	t.Parallel()
	type want struct {
		images   []string
		services []string
		dflt     string
		unread   *Problem
	}
	repeated := func(name string) string { return strings.Repeat("$"+name, 1000) }
	tests := []struct {
		name string
		yaml string
		cicd map[string]Variable
		want want
	}{
		{
			name: "job over global, CI/CD over both, predefined last",
			yaml: "variables:\n  REG: global\n  TAG: \"1\"\ndefault:\n  image: $REG/d:$TAG\n" +
				".base:\n  variables:\n    TAG: base\na:\n  extends: .base\n  variables:\n    REG: job\n  image: ${REG}/a:$TAG\n" +
				"b:\n  image: $CI_TEMPLATE_REGISTRY_HOST/b:$TAG\nc:\n  image: $SECRET/c\n",
			cicd: map[string]Variable{"SECRET": {Value: "cicd"}, "TAG": {Value: "cicd"}},
			want: want{images: []string{"job/a:cicd", "registry.gitlab.com/b:cicd", "cicd/c"}, dflt: "global/d:cicd"},
		},
		{
			name: "unknown left as written, nested, raw and $$",
			yaml: "variables:\n  A: $B\n  B: $C\n  C: deep\n  R:\n    value: $C\n    expand: false\n" +
				"x:\n  image: $A/$UNKNOWN:${NOPE}\ny:\n  image: $R/$$C\nz:\n  image: $LOOP\n",
			cicd: map[string]Variable{"LOOP": {Value: "$LOOP"}},
			want: want{images: []string{"deep/$UNKNOWN:${NOPE}", "$C/$$C", "$LOOP"}},
		},
		{
			name: "services, with the job's variables",
			yaml: "variables:\n  V: \"27\"\nbuild:\n  image: x\n  variables:\n    V: \"28\"\n  services: [docker:$V-dind, redis:7]\n",
			want: want{images: []string{"x"}, services: []string{"docker:28-dind", "redis:7"}},
		},
		{
			name: "a value that grows over the limit",
			yaml: "variables:\n  A: " + repeated("B") + "\n  B: " + repeated("C") + "\n  C: " + repeated("D") + "\n  D: x\nbuild:\n  image: $A\n",
			want: want{unread: &Problem{File: ".gitlab-ci.yml", Line: 7, Message: tooManyValues}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, err := parse([]byte(tt.yaml))
			require.NoError(t, err)
			c.Expand(tt.cicd)
			assert.Equal(t, tt.want.unread, c.Plumber.Unread)
			if tt.want.unread != nil {
				return
			}
			var images, services []string
			for _, j := range c.Jobs {
				images = append(images, j.Image.Name)
				for _, s := range j.Services {
					services = append(services, s.Name)
				}
			}
			assert.Equal(t, tt.want.images, images)
			assert.Equal(t, tt.want.services, services)
			if tt.want.dflt != "" {
				assert.Equal(t, tt.want.dflt, c.Plumber.DefaultImage.Name)
			}
		})
	}
}

func TestConfigExpandInherited(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		yaml string
		want string
	}{
		{name: "the job's variable in the default image", yaml: "build:\n  variables: {TAG: latest}\n", want: "alpine:latest"},
		{name: "no variable of its own", yaml: "build: {}\n", want: "alpine:3.20"},
		{name: "no global variable", yaml: "build:\n  inherit: {variables: false}\n", want: "alpine:$TAG"},
		{name: "another global variable", yaml: "build:\n  inherit: {variables: [OTHER]}\n", want: "alpine:$TAG"},
		{name: "this global variable", yaml: "build:\n  inherit: {variables: [TAG]}\n", want: "alpine:3.20"},
		{name: "its own image", yaml: "build:\n  image: own:$TAG\n  inherit: {variables: false}\n", want: "own:$TAG"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, err := parse([]byte("variables: {TAG: \"3.20\", OTHER: x}\ndefault: {image: \"alpine:$TAG\"}\n" + tt.yaml))
			require.NoError(t, err)
			c.Expand(nil)
			assert.Equal(t, tt.want, c.JobImage(c.Jobs[0]).Name)
			assert.Equal(t, "alpine:3.20", c.Plumber.DefaultImage.Name)
		})
	}
}

func TestConfigJobVariable(t *testing.T) {
	t.Parallel()
	c := &Config{Variables: map[string]Variable{"A": {Value: "global"}, "B": {Value: "global"}}}
	type want struct {
		value string
		ok    bool
	}
	tests := []struct {
		name     string
		job      Job
		variable string
		want     want
	}{
		{name: "its own first, even empty", job: Job{Variables: map[string]Variable{"A": {}}}, variable: "A", want: want{ok: true}},
		{name: "the global one", variable: "B", want: want{value: "global", ok: true}},
		{name: "a global one it doesn't inherit", job: Job{Plumber: JobFacts{GlobalVariables: Inheritance{Partial: true}}}, variable: "B"},
		{name: "unknown", variable: "C"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			v, ok := c.JobVariable(tt.job, tt.variable)
			assert.Equal(t, tt.want, want{value: v.Value, ok: ok})
		})
	}
}

func TestConfigExpandEnvironment(t *testing.T) {
	t.Parallel()
	c, err := parse([]byte("build:\n  variables: {ENV: prod}\n  environment: $ENV/$OTHER\n"))
	require.NoError(t, err)
	c.Expand(nil)
	assert.Equal(t, "prod/$OTHER", c.Jobs[0].Environment)
}
