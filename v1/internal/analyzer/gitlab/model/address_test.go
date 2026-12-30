package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestHasDotSegment(t *testing.T) {
	t.Parallel()
	type want struct {
		dot bool
	}
	tests := []struct {
		name    string
		address string
		want    want
	}{
		{name: "a plain path", address: "gitlab.com/g/scan"},
		{name: "a .. segment", address: "gitlab.com/g/../scan", want: want{dot: true}},
		{name: "a . segment", address: "gitlab.com/./scan", want: want{dot: true}},
		{name: "an encoded dot", address: "gitlab.com/g/%2e%2e/scan", want: want{dot: true}},
		{name: "an encoded slash", address: "gitlab.com/g/x%2f..%2fevil/scan", want: want{dot: true}},
		{name: "a backslash", address: `gitlab.com/g/x\..\evil/scan`, want: want{dot: true}},
		{name: "dots inside a name", address: "gitlab.com/g/a..b"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{dot: HasDotSegment(tt.address)})
		})
	}
}
