package config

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
			provider := configSchema().keys[tt.provider]
			for name, path := range paths {
				control, ok := provider.keys[path[0]]
				if !assert.Truef(t, ok, "%s: no control %s", name, path[0]) {
					continue
				}
				_, ok = control.keys[path[1]]
				assert.Truef(t, ok, "%s: no check %s.%s", name, path[0], path[1])
			}
		})
	}
}
