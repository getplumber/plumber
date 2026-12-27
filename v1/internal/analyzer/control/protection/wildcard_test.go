package protection

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestWildcard(t *testing.T) {
	t.Parallel()
	type want struct {
		wildcard bool
	}
	tests := []struct {
		name    string
		pattern string
		want    want
	}{
		{name: "a name", pattern: "release/v1.2"},
		{name: "a star", pattern: "release/*", want: want{wildcard: true}},
		{name: "a class", pattern: "v[0-9]", want: want{wildcard: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.wildcard, Wildcard(tt.pattern))
		})
	}
}
