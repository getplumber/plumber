package symlink

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestResolve(t *testing.T) {
	t.Parallel()
	links := map[string]string{"a": "b", "b": "c/d", "c/up": "..", "out": "../x", "abs": "/x", "loop": "loop/x", "root": "."}
	type want struct {
		path string
		ok   bool
	}
	tests := []struct {
		path string
		want want
	}{
		{path: "", want: want{path: ".", ok: true}},
		{path: "x/y", want: want{path: "x/y", ok: true}},
		{path: "a/f", want: want{path: "c/d/f", ok: true}},
		{path: "c/up/c/f", want: want{path: "c/f", ok: true}},
		{path: "root/f", want: want{path: "f", ok: true}},
		{path: "root", want: want{path: ".", ok: true}},
		{path: ".."},
		{path: "../x"},
		{path: "/x"},
		{path: "out/f"},
		{path: "abs/f"},
		{path: "loop"},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			t.Parallel()
			got, ok := Resolve(tt.path, func(name string) (string, bool) {
				target, ok := links[name]
				return target, ok
			})
			assert.Equal(t, tt.want, want{path: got, ok: ok})
		})
	}
}
