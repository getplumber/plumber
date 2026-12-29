package text

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestFileName(t *testing.T) {
	t.Parallel()
	sha := strings.Repeat("a1", 20)
	tests := []struct {
		name, file, want string
	}{
		{name: "a setting", want: "settings"},
		{name: "a file of the repository", file: ".gitlab-ci.yml", want: ".gitlab-ci.yml"},
		{name: "GitHub", file: "https://github.com/o/r/blob/" + sha + "/a/action.yml", want: "o/r@a1a1a1a:a/action.yml"},
		{name: "GitLab", file: "https://gitlab.com/g/s/p/-/raw/main/ci/a.yml", want: "g/s/p@main:ci/a.yml"},
		{name: "another website", file: "https://ci.example.com/a.yml", want: "https://ci.example.com/a.yml"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, fileName(tt.file))
		})
	}
}

func TestShortRef(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, ref, want string
	}{
		{name: "a branch", ref: "main", want: "main"},
		{name: "a commit", ref: strings.Repeat("b", 40), want: "bbbbbbb"},
		{name: "a branch as long as a commit", ref: strings.Repeat("z", 40), want: strings.Repeat("z", 40)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, ShortRef(tt.ref))
		})
	}
}
