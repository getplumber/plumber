package target

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestProviderOf(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		host  string
		want  string
		exact bool
	}{
		{name: "github.com", host: "github.com", want: "github", exact: true},
		{name: "ghe.com", host: "acme.ghe.com", want: "github", exact: true},
		{name: "gitlab.com", host: "gitlab.com", want: "gitlab", exact: true},
		{name: "case", host: "GitLab.com", want: "gitlab", exact: true},
		{name: "word github", host: "github.corp.io", want: "github"},
		{name: "word gitlab", host: "gitlab.corp.io", want: "gitlab"},
		{name: "both words", host: "github-to-gitlab.corp.io"},
		{name: "no word", host: "code.corp.io"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, exact := ProviderOf(tt.host)
			assert.Equal(t, tt.want, got)
			assert.Equal(t, tt.exact, exact)
		})
	}
}

func TestDefaultHost(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "github.com", DefaultHost("github"))
	assert.Equal(t, "gitlab.com", DefaultHost("gitlab"))
	assert.Empty(t, DefaultHost("other"))
}

func TestTitle(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "GitHub", Title("github"))
	assert.Equal(t, "GitLab", Title("gitlab"))
	assert.Equal(t, "other", Title("other"))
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
