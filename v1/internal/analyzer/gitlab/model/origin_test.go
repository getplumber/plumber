package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfigOrigin(t *testing.T) {
	t.Parallel()
	type want struct {
		origin    Origin
		overrides []string
	}
	sast := Origin{Kind: "template", Location: "Jobs/SAST.gitlab-ci.yml"}
	tests := []struct {
		name     string
		main     string
		included string
		want     want
	}{
		{name: "a job of the project's own files", main: "build: {}\n", want: want{origin: Origin{Kind: Hardcoded}}},
		{name: "a job of an include", included: "build: {}\n", want: want{origin: sast}},
		{
			name:     "the project's own files redefine keys of an included job, at any depth",
			included: "build:\n  script: [a]\n  variables:\n    A: a\n",
			main:     "build:\n  variables:\n    B: b\n  rules:\n    - when: never\n  extends: .x\n.x: {}\n",
			want:     want{origin: sast, overrides: []string{"rules", "when"}},
		},
		{
			name:     "an alias in its own value",
			included: "build:\n  script: [a]\n",
			main:     "build: &a\n  script: [b]\n  variables:\n    x: *a\n",
			want:     want{origin: sast, overrides: []string{"script"}},
		},
		{name: "a job extending an included job", included: ".sast: {}\n", main: "build:\n  extends: [.own, .sast]\n.own: {}\n", want: want{origin: sast}},
		{
			name:     "a job extending an included job through a job of the project",
			included: ".sast: {}\n",
			main:     "build:\n  extends: .own\n.own:\n  extends: .sast\n",
			want:     want{origin: sast},
		},
		{name: "a job extending a job of the project", main: "build:\n  extends: .own\n.own: {}\n", want: want{origin: Origin{Kind: Hardcoded}}},
		{name: "a job extending a job no file has", main: "build:\n  extends: .gone\n", want: want{}},
		{name: "a job whose extends can't be resolved", main: "build:\n  extends: !reference [.gone, x]\n", want: want{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			inc := Decode("https://h/o/t/-/blob/s/sast.yml", []byte(tt.included))
			inc.Origin = sast
			c, err := Build(Decode(".gitlab-ci.yml", []byte(tt.main)), []Source{inc})
			require.NoError(t, err)
			require.Len(t, c.Jobs, 1)
			got := c.Jobs[0]
			assert.Equal(t, tt.want, want{origin: Origin{Kind: got.Plumber.Origin, Location: got.Plumber.Include}, overrides: got.Plumber.Overrides})
		})
	}
}

func TestConfigIncluded(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		job  string
		want inclusion
	}{
		{name: "what a job shares is read once", job: "build", want: inclusion{file: "read-before.yml", known: true}},
		{name: "a cycle has no known origin", job: "a"},
		{name: "a cycle, read from its other job", job: "b"},
		{name: "no such job", job: "gone", want: inclusion{known: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, err := Build(Decode(".gitlab-ci.yml", []byte(".base: {}\nbuild:\n  extends: .base\na:\n  extends: b\nb:\n  extends: [a, .base]\n")), nil)
			require.NoError(t, err)
			delete(c.inclusions, "build")
			c.inclusions[".base"] = inclusion{file: "read-before.yml", known: true}
			assert.Equal(t, tt.want, c.included(tt.job))
		})
	}
}
