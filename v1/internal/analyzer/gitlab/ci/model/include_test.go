package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIncludes(t *testing.T) {
	t.Parallel()
	type want struct {
		includes []Include
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "invalid YAML", yaml: "include: [\n"},
		{name: "not a mapping", yaml: "- a\n"},
		{name: "no include", yaml: "build: {}\n"},
		{name: "one local path", yaml: "include: /ci/a.yml\n", want: want{includes: []Include{{Local: "ci/a.yml"}}}},
		{name: "one mapping", yaml: "include:\n  local: ci/a.yml\n", want: want{includes: []Include{{Local: "ci/a.yml"}}}},
		{
			name: "a list of every kind",
			yaml: "include:\n  - a.yml\n  - https://x/r.yml\n  - http://x/r.yml\n  - local: b.yml\n  - local: $D/c.yml\n" +
				"  - project: g/p\n    file: [x.yml, y.yml]\n  - project: g/p\n    file: z.yml\n  - project: g/p\n    file: []\n" +
				"  - remote: https://x\n  - template: T.yml\n  - component: c@1\n  - [nested]\n",
			want: want{includes: []Include{
				{Local: "a.yml"}, {}, {}, {Local: "b.yml"}, {}, {}, {}, {}, {}, {}, {}, {}, {},
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.includes, Includes([]byte(tt.yaml)))
		})
	}
}
