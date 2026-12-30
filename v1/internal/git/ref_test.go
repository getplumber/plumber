package git

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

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
