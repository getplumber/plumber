package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCacheMode(t *testing.T) {
	t.Parallel()
	type want struct {
		mode *CacheMode
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "at the line of its key", yaml: "a: b\ncache-mode: write\n", want: want{mode: &CacheMode{Value: "write", Line: 2}}},
		{name: "none", yaml: "a: b\n"},
		{name: "null", yaml: "cache-mode:\n"},
		{name: "not a string", yaml: "cache-mode: [write]\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.mode, cacheMode(node(t, tt.yaml)))
		})
	}
}
