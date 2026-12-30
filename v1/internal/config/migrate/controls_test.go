package migrate

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestControlPaths(t *testing.T) {
	t.Parallel()
	type want struct {
		count int
	}
	tests := []struct {
		name     string
		provider string
		want     want
	}{
		{name: "gitlab", provider: "gitlab", want: want{count: 27}},
		{name: "github", provider: "github", want: want{count: 28}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			paths := controlPaths[tt.provider]
			assert.Len(t, paths, tt.want.count)
			for name, path := range paths {
				assert.True(t, hasKey(tt.provider+"."+path), "%s: no %s", name, path)
			}
		})
	}
}
