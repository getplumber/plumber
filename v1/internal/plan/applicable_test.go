package plan

import (
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/check"
)

func TestApplicable(t *testing.T) {
	t.Parallel()
	all := []analyzer.Analyzer{
		fake{name: "github", provider: "github", markers: []string{"/.github/workflows/"}},
		fake{name: "gitlab", provider: "gitlab", markers: []string{"/ci/main.yml"}},
		fake{name: "lint", markers: []string{"lint.toml", "/.config/lint/"}},
		fake{name: "mise", controls: []check.Control{ctl("mise")}},
		fake{name: "off", controls: []check.Control{{Name: "off"}}},
	}
	tests := []struct {
		name string
		in   analyzer.Input
		want []string
	}{
		{name: "GitHub: its analyzers and those of any forge", in: onGitHub, want: []string{"github", "lint", "mise", "off"}},
		{name: "GitLab", in: analyzer.Input{Provider: forge("gitlab")}, want: []string{"gitlab", "lint", "mise", "off"}},
		{name: "offline: the analyzers whose markers are there, and those with none but a check on", in: analyzer.Input{Files: fstest.MapFS{"ci/main.yml": {}, ".config/lint/a.toml": {}}}, want: []string{"gitlab", "lint", "mise"}},
		{name: "offline: no marker there", in: analyzer.Input{Files: fstest.MapFS{".gitlab-ci.yml": {}}}, want: []string{"mise"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got []string
			for _, a := range all {
				if onProvider(a, tt.in) && hasFilesToCheck(step{analyzer: a, controls: a.Controls()}, tt.in) {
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
	lint := fake{name: "lint", markers: []string{"lint.toml", "/.lint/"}}
	mise := fake{name: "mise"}
	tests := []struct {
		name string
		all  []analyzer.Analyzer
		want string
	}{
		{name: "none"},
		{name: "one", all: []analyzer.Analyzer{gl}, want: "gitlab (ci/main.yml)"},
		{name: "two", all: []analyzer.Analyzer{gh, mise}, want: "github (.github/workflows) or mise (no check turned on)"},
		{name: "three", all: []analyzer.Analyzer{gh, gl, lint}, want: "github (.github/workflows), gitlab (ci/main.yml) or lint (lint.toml, ...)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, describe(tt.all))
		})
	}
}
