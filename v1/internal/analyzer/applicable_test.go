package analyzer

import (
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
)

func TestApplies(t *testing.T) {
	t.Parallel()
	all := []Analyzer{
		fake{name: "github", provider: "github", markers: []string{"/.github/workflows/"}},
		fake{name: "gitlab", provider: "gitlab", markers: []string{"/ci/main.yml"}},
		fake{name: "mise", markers: []string{"mise.toml", "/.config/mise/"}},
	}
	tests := []struct {
		name string
		in   Input
		want []string
	}{
		{name: "GitHub: its analyzers and those of any forge", in: onGitHub, want: []string{"github", "mise"}},
		{name: "GitLab", in: Input{Provider: forge("gitlab")}, want: []string{"gitlab", "mise"}},
		{name: "offline: the analyzers whose markers are there", in: Input{Files: fstest.MapFS{"ci/main.yml": {}, ".config/mise/config.toml": {}}}, want: []string{"gitlab", "mise"}},
		{name: "offline: no marker", in: Input{Files: fstest.MapFS{".gitlab-ci.yml": {}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got []string
			for _, a := range all {
				if applies(a, tt.in) {
					got = append(got, a.Name())
				}
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestDescribe(t *testing.T) {
	t.Parallel()
	gh := fake{name: "github", markers: []string{"/.github/workflows/"}}
	gl := fake{name: "gitlab", markers: []string{"/ci/main.yml"}}
	mise := fake{name: "mise", markers: []string{"mise.toml", "/.mise/"}}
	settings := fake{name: "settings"}
	tests := []struct {
		name string
		all  []Analyzer
		want string
	}{
		{name: "none"},
		{name: "one", all: []Analyzer{gl, settings}, want: "gitlab (ci/main.yml)"},
		{name: "two", all: []Analyzer{gh, mise}, want: "github (.github/workflows) or mise (mise.toml, ...)"},
		{name: "three", all: []Analyzer{gh, gl, mise}, want: "github (.github/workflows), gitlab (ci/main.yml) or mise (mise.toml, ...)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, describe(tt.all))
		})
	}
}
