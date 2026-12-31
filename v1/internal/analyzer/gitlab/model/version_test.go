package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPartialVersion(t *testing.T) {
	t.Parallel()
	tests := []struct {
		ref  string
		want bool
	}{
		{ref: "1", want: true},
		{ref: "1.2", want: true},
		{ref: "~latest", want: true},
		{ref: "1.2.3"},
		{ref: "v1"},
		{ref: "main"},
		{ref: ""},
	}
	for _, tt := range tests {
		t.Run(tt.ref, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, PartialVersion(tt.ref))
		})
	}
}

func TestResolvePartial(t *testing.T) {
	t.Parallel()
	versions := []string{"2.0.0-rc1", "1.10.0", "1.2.1", "1.2.0", "10.0.0-rc1"}
	tests := []struct {
		name    string
		partial string
		want    string
	}{
		{name: "the newest of a major version", partial: "1", want: "1.10.0"},
		{name: "the newest of a minor version", partial: "1.2", want: "1.2.1"},
		{name: "the latest is never a pre-release", partial: "~latest", want: "1.10.0"},
		{name: "a major version with only a pre-release", partial: "2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, ResolvePartial(versions, tt.partial))
		})
	}
}

func TestNewestVersion(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		versions []string
		want     string
	}{
		{name: "by version, not by text", versions: []string{"1.2.0", "1.10.0", "1.9.3"}, want: "1.10.0"},
		{name: "with a v prefix", versions: []string{"v2.0.0", "v10.0.0"}, want: "v10.0.0"},
		{name: "a pre-release isn't the newest", versions: []string{"2.0.0-rc1", "1.4.0"}, want: "1.4.0"},
		{name: "only pre-releases", versions: []string{"1.0.0-rc1", "1.0.0-rc2"}, want: "1.0.0-rc2"},
		{name: "text that isn't a version", versions: []string{"alpha", "beta"}, want: "beta"},
		{name: "none"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, NewestVersion(tt.versions))
		})
	}
}

func TestOlderVersion(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name            string
		version, latest string
		want            bool
	}{
		{name: "older", version: "1.4.0", latest: "1.5.0", want: true},
		{name: "the same, with a v prefix", version: "v1.5.0", latest: "1.5.0"},
		{name: "newer than the latest", version: "2.0.0", latest: "1.9.0"},
		{name: "a pre-release of the latest", version: "1.0.0-rc1", latest: "1.0.0", want: true},
		{name: "a pre-release of the next one", version: "2.0.0-rc1", latest: "1.9.0"},
		{name: "text that isn't a version", version: "a", latest: "1.0.0", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, OlderVersion(tt.version, tt.latest))
		})
	}
}
