package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVariables(t *testing.T) {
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
			want: want{vars: map[string]Variable{"A": {Value: "a"}, "B": {Value: "2"}, "C": {Value: "c"}, "D": {Value: "$X", Raw: true}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.vars, variables(node(t, tt.yaml)))
		})
	}
}

func TestConfigExpand(t *testing.T) {
	t.Parallel()
	type want struct {
		images []string
		dflt   string
	}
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
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, err := parse(".gitlab-ci.yml", []byte(tt.yaml))
			require.NoError(t, err)
			c.Expand(tt.cicd)
			var images []string
			for _, j := range c.Jobs {
				images = append(images, j.Image.Ref)
			}
			assert.Equal(t, tt.want.images, images)
			if tt.want.dflt != "" {
				assert.Equal(t, tt.want.dflt, c.Default.Ref)
			}
		})
	}
}
