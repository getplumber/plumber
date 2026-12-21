package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDocumentProblems(t *testing.T) {
	t.Parallel()
	type want struct {
		problems []string
	}
	tests := []struct {
		name string
		ci   *Config
		want want
	}{
		{name: "no problem", ci: &Config{Path: ".gitlab-ci.yml"}},
		{
			name: "each problem with the path of its file",
			ci: &Config{
				Path:     ".gitlab-ci.yml",
				Problems: []Problem{{File: ".gitlab-ci.yml", Line: 3, Message: "x"}, {File: "ci/a.yml", Line: 1, Message: "y"}},
			},
			want: want{problems: []string{".gitlab-ci.yml: line 3: x", "ci/a.yml: line 1: y"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in := &Document{CI: tt.ci}
			assert.Equal(t, tt.want.problems, in.Problems())
		})
	}
}
