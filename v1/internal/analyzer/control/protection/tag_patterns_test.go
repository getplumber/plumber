package protection

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestTagPatterns(t *testing.T) {
	t.Parallel()
	type want struct {
		patterns []string
	}
	tests := []struct {
		name string
		raw  []string
		want want
	}{
		{name: "none", want: want{patterns: []string{}}},
		{name: "the refs/tags/ prefix dropped, and what is left empty", raw: []string{"refs/tags/v*", "refs/tags/", "", "x"}, want: want{patterns: []string{"v*", "x"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{patterns: TagPatterns(tt.raw)})
		})
	}
}
