package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestSourceInputs(t *testing.T) {
	t.Parallel()
	type want struct {
		inputs map[string]map[string]string
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "no include", yaml: "build: {}\n", want: want{inputs: map[string]map[string]string{}}},
		{
			name: "the scalar inputs of each component, by path",
			yaml: "include:\n  - component: ${CI_SERVER_FQDN}/g/scan/main@1\n    inputs:\n      job_name: scan\n      stage: test\n      list: [a]\n" +
				"  - component: gitlab.com/g/lint/lint@2\n  - local: a.yml\n  - component: [x]\n  - c.yml\n",
			want: want{inputs: map[string]map[string]string{
				"g/scan/main": {"job_name": "scan", "stage": "test"},
				"g/lint/lint": {},
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.inputs, Decode("ci.yml", []byte(tt.yaml)).Inputs())
		})
	}
}

func TestSourceInterpolate(t *testing.T) {
	t.Parallel()
	type want struct {
		yaml string
	}
	const spec = "spec:\n  inputs:\n    job_name:\n      default: scan\n    stage:\n      default: test\n    list:\n      default: [a]\n    bare: {}\n---\n"
	const content = "\"$[[ inputs.job_name ]]\":\n  stage: $[[inputs.stage]]\n  script:\n    - $[[ inputs.list ]]\n    - $[[ inputs.other ]]\n" +
		".base: &base\n  extends: .$[[ inputs.job_name ]]\nalias: *base\n"
	tests := []struct {
		name  string
		yaml  string
		given map[string]string
		want  want
	}{
		{
			name: "the defaults",
			yaml: spec + content,
			want: want{yaml: "\"scan\":\n  stage: test\n  script:\n    - $[[ inputs.list ]]\n    - $[[ inputs.other ]]\n.base: &base\n  extends: .scan\nalias: *base\n"},
		},
		{
			name:  "the inputs given win",
			yaml:  spec + content,
			given: map[string]string{"job_name": "sast", "other": "o"},
			want:  want{yaml: "\"sast\":\n  stage: test\n  script:\n    - $[[ inputs.list ]]\n    - o\n.base: &base\n  extends: .sast\nalias: *base\n"},
		},
		{name: "no spec", yaml: content, want: want{yaml: content}},
		{name: "empty file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			src := Decode("c.yml", []byte(tt.yaml))
			src.Interpolate(tt.given)
			assert.Equal(t, encode(t, Decode("want.yml", []byte(tt.want.yaml)).root), encode(t, src.root))
		})
	}
}

func encode(t *testing.T, n *yaml.Node) string {
	t.Helper()
	if n == nil {
		return ""
	}
	out, err := yaml.Marshal(n)
	require.NoError(t, err)
	return string(out)
}
