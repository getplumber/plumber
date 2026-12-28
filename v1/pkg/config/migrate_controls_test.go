package config

import (
	"reflect"
	"strings"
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
				keys := append([]string{tt.provider}, strings.Split(path, ".")...)
				assert.True(t, hasKey(reflect.TypeFor[Config](), keys), "%s: no %s", name, path)
			}
		})
	}
}
