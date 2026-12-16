package target

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCheckHost(t *testing.T) {
	t.Parallel()

	type want struct {
		error assert.ErrorAssertionFunc
	}
	tests := []struct {
		name     string
		provider string
		host     string
		want     want
	}{
		{name: "github.com on GitHub", provider: "github", host: "github.com", want: want{error: assert.NoError}},
		{name: "ghe.com on GitHub", provider: "github", host: "acme.ghe.com", want: want{error: assert.NoError}},
		{name: "another host on GitHub", provider: "github", host: "code.corp.io", want: want{error: assert.NoError}},
		{name: "gitlab.com on GitLab", provider: "gitlab", host: "gitlab.com", want: want{error: assert.NoError}},
		{name: "another host on GitLab", provider: "gitlab", host: "gitlab.corp.io", want: want{error: assert.NoError}},
		{
			name:     "github.com on GitLab",
			provider: "gitlab",
			host:     "github.com",
			want:     want{error: equalError("github.com is a GitHub host: run plumber analyze github")},
		},
		{
			name:     "ghe.com on GitLab",
			provider: "gitlab",
			host:     "acme.ghe.com",
			want:     want{error: equalError("acme.ghe.com is a GitHub host: run plumber analyze github")},
		},
		{
			name:     "gitlab.com on GitHub",
			provider: "github",
			host:     "gitlab.com",
			want:     want{error: equalError("gitlab.com is a GitLab host: run plumber analyze gitlab")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.want.error(t, CheckHost(tt.provider, tt.host))
		})
	}
}

func TestKnownProviderOwnsHost(t *testing.T) {
	t.Parallel()

	gh, gl := knownProviders[0], knownProviders[1]
	type want struct {
		owns bool
	}
	tests := []struct {
		name     string
		provider knownProvider
		host     string
		want     want
	}{
		{name: "GitHub, github.com", provider: gh, host: "github.com", want: want{owns: true}},
		{name: "GitHub, ghe.com", provider: gh, host: "acme.ghe.com", want: want{owns: true}},
		{name: "GitHub, gitlab.com", provider: gh, host: "gitlab.com"},
		{name: "GitLab, gitlab.com", provider: gl, host: "gitlab.com", want: want{owns: true}},
		{name: "GitLab, ghe.com", provider: gl, host: "acme.ghe.com"},
		{name: "GitLab, self-managed", provider: gl, host: "gitlab.corp.io"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.owns, tt.provider.ownsHost(tt.host))
		})
	}
}
