package protection

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSearches(t *testing.T) {
	t.Parallel()
	type want struct {
		prefixes []string
	}
	tests := []struct {
		name     string
		patterns []string
		want     want
	}{
		{name: "none", want: want{}},
		{name: "names and wildcards, up to the first", patterns: []string{"main", "release/*", "v{1,2}"}, want: want{prefixes: []string{"main", "release/", "v"}}},
		{name: "a prefix another covers", patterns: []string{"release/v1/*", "release/*", "release/*"}, want: want{prefixes: []string{"release/"}}},
		{name: "a leading wildcard: everything", patterns: []string{"main", "*-prod"}, want: want{prefixes: []string{""}}},
		{name: "GitLab's anchors end the prefix, an empty name adds none", patterns: []string{"deploy$x/*", "", "^a"}, want: want{prefixes: []string{""}}},
		{name: "an anchor inside a name", patterns: []string{"deploy$x"}, want: want{prefixes: []string{"deploy"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{prefixes: Searches(tt.patterns)})
		})
	}
}
