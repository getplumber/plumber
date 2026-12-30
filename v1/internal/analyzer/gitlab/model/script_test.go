package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfigScripts(t *testing.T) {
	t.Parallel()
	type want struct {
		scripts []Script
	}
	at := func(text string, line int) Script {
		return Script{Text: text, File: ".gitlab-ci.yml", Line: line}
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "none", yaml: "build:\n  stage: test\n"},
		{
			name: "before_script, script and after_script, in that order",
			yaml: "build:\n  after_script: [a]\n  script: s\n  before_script: [b]\n",
			want: want{scripts: []Script{at("b", 4), at("s", 3), {Text: "a", File: ".gitlab-ci.yml", Line: 2, NewShell: true}}},
		},
		{
			name: "a block scalar starts on the line after its indicator",
			yaml: "build:\n  script:\n    - |\n      eval x\n      echo y\n",
			want: want{scripts: []Script{at("eval x\necho y\n", 4)}},
		},
		{
			name: "references and nested lists are flattened",
			yaml: ".setup:\n  script: [one, two]\nbuild:\n  script:\n    - !reference [.setup, script]\n    - [three]\n    - three-and-a-half: x\n    - null\n    - four\n",
			want: want{scripts: []Script{at("one", 2), at("two", 2), at("three", 6), at("four", 9)}},
		},
		{
			name: "an alias in the list",
			yaml: ".s: &s [a, b]\nbuild:\n  script: [*s, echo c]\n",
			want: want{scripts: []Script{at("a", 1), at("b", 1), at("echo c", 3)}},
		},
		{
			name: "a reference to a job the file doesn't have",
			yaml: "build:\n  script:\n    - !reference [.missing, script]\n    - x\n",
			want: want{scripts: []Script{at("x", 4)}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, err := parse([]byte(tt.yaml))
			require.NoError(t, err)
			chain, _ := c.chain("build")
			assert.Equal(t, tt.want.scripts, c.scripts(chain, nil))
		})
	}
}
