package model

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func release(parts ...int64) Version {
	out := Version{}
	for _, p := range parts {
		out = append(out, p)
	}
	return append(out, 1, "")
}

func TestIsCommitSHA(t *testing.T) {
	t.Parallel()
	type want struct {
		sha bool
	}
	tests := []struct {
		name string
		ref  string
		want want
	}{
		{name: "40 characters, in any case", ref: strings.Repeat("aB", 20), want: want{sha: true}},
		{name: "a short one", ref: "abcdef1"},
		{name: "a tag", ref: "v1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.sha, IsCommitSHA(tt.ref))
		})
	}
}

func TestTagVersions(t *testing.T) {
	t.Parallel()
	type want struct {
		span *Span
	}
	tests := []struct {
		name string
		tag  string
		want want
	}{
		{name: "a release", tag: "v1.2.3", want: want{span: &Span{Low: release(1, 2, 3, 0), High: release(1, 2, 3, 0)}}},
		{name: "a major moves over its releases", tag: "v4", want: want{span: &Span{Low: release(4, 0, 0, 0), High: release(4, unboundPart, unboundPart, 0)}}},
		{name: "a minor over its patches", tag: "4.1", want: want{span: &Span{Low: release(4, 1, 0, 0), High: release(4, 1, unboundPart, 0)}}},
		{
			name: "a pre-release", tag: "v1.2.3-rc.1",
			want: want{span: &Span{Low: Version{int64(1), int64(2), int64(3), int64(0), 0, "rc.1"}, High: Version{int64(1), int64(2), int64(3), int64(0), 0, "rc.1"}}},
		},
		{name: "a branch", tag: "main"},
		{name: "none"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.span, TagVersions(tt.tag))
		})
	}
}

func TestBounds(t *testing.T) {
	t.Parallel()
	type want struct {
		bounds []Bound
		ok     bool
	}
	tests := []struct {
		name  string
		given string
		want  want
	}{
		{name: "none", want: want{bounds: []Bound{}, ok: true}},
		{
			name: "two ends", given: ">= 4.0.0, < 4.1.3",
			want: want{bounds: []Bound{{Operator: ">=", Version: release(4, 0, 0, 0)}, {Operator: "<", Version: release(4, 1, 3, 0)}}, ok: true},
		},
		{name: "one version", given: "= 1.2.3", want: want{bounds: []Bound{{Operator: "=", Version: release(1, 2, 3, 0)}}, ok: true}},
		{name: "a version with no operator", given: "1.2.3", want: want{bounds: []Bound{{Operator: "=", Version: release(1, 2, 3, 0)}}, ok: true}},
		{name: "an operator it doesn't know", given: "~> 1.2", want: want{bounds: []Bound{}}},
		{name: "not a version", given: "< next", want: want{bounds: []Bound{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			bounds, ok := Bounds(tt.given)
			assert.Equal(t, tt.want.ok, ok)
			assert.Equal(t, tt.want.bounds, bounds)
		})
	}
}

func TestIsRelease(t *testing.T) {
	t.Parallel()
	type want struct {
		release bool
	}
	tests := []struct {
		name string
		tag  string
		want want
	}{
		{name: "a release", tag: "v1.2.3", want: want{release: true}},
		{name: "a moving tag", tag: "v1"},
		{name: "a moving minor", tag: "v1.2"},
		{name: "a pre-release", tag: "v1.2.3-rc.1"},
		{name: "a moving tag with a suffix", tag: "v3-node20"},
		{name: "not a version", tag: "latest"},
		{name: "none"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.release, IsRelease(tt.tag))
		})
	}
}

func TestMoreSpecificTag(t *testing.T) {
	t.Parallel()
	type want struct {
		tag string
	}
	tests := []struct {
		name string
		a, b string
		want want
	}{
		{name: "the first one", b: "v1", want: want{tag: "v1"}},
		{name: "a release over a moving tag", a: "v4", b: "v4.1.3", want: want{tag: "v4.1.3"}},
		{name: "a moving tag after the release", a: "v4.1.3", b: "v4", want: want{tag: "v4.1.3"}},
		{name: "the highest of two releases", a: "v4.1.3", b: "v4.2.0", want: want{tag: "v4.2.0"}},
		{name: "a release over its pre-release", a: "v4.1.3-rc.1", b: "v4.1.3", want: want{tag: "v4.1.3"}},
		{name: "a pre-release after its release", a: "v4.1.3", b: "v4.1.3-rc.1", want: want{tag: "v4.1.3"}},
		{name: "a version over a name", a: "latest", b: "v1", want: want{tag: "v1"}},
		{name: "a name after a version", a: "v1", b: "latest", want: want{tag: "v1"}},
		{name: "two names", a: "latest", b: "stable", want: want{tag: "latest"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.tag, MoreSpecificTag(tt.a, tt.b))
		})
	}
}
