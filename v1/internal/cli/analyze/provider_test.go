package analyze

import (
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/provider/github"
	"github.com/getplumber/plumber/v1/internal/provider/gitlab"
	"github.com/getplumber/plumber/v1/pkg/config"
)

func TestCheckHost(t *testing.T) {
	t.Parallel()

	type want struct {
		error assert.ErrorAssertionFunc
	}
	tests := []struct {
		name string
		spec providerSpec
		host string
		want want
	}{
		{name: "github.com on GitHub", spec: githubSpec, host: "github.com", want: want{error: assert.NoError}},
		{name: "ghe.com on GitHub", spec: githubSpec, host: "acme.ghe.com", want: want{error: assert.NoError}},
		{name: "another host on GitHub", spec: githubSpec, host: "code.corp.io", want: want{error: assert.NoError}},
		{name: "gitlab.com on GitLab", spec: gitlabSpec, host: "gitlab.com", want: want{error: assert.NoError}},
		{name: "another host on GitLab", spec: gitlabSpec, host: "gitlab.corp.io", want: want{error: assert.NoError}},
		{
			name: "github.com on GitLab",
			spec: gitlabSpec,
			host: "github.com",
			want: want{error: equalError("github.com is a GitHub host: run plumber analyze github")},
		},
		{
			name: "ghe.com on GitLab",
			spec: gitlabSpec,
			host: "acme.ghe.com",
			want: want{error: equalError("acme.ghe.com is a GitHub host: run plumber analyze github")},
		},
		{
			name: "gitlab.com on GitHub",
			spec: githubSpec,
			host: "gitlab.com",
			want: want{error: equalError("gitlab.com is a GitLab host: run plumber analyze gitlab")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.want.error(t, checkHost(tt.spec, tt.host))
		})
	}
}

func TestProviderSpecOwnsHost(t *testing.T) {
	t.Parallel()

	type want struct {
		owns bool
	}
	tests := []struct {
		name string
		spec providerSpec
		host string
		want want
	}{
		{name: "GitHub, github.com", spec: githubSpec, host: "github.com", want: want{owns: true}},
		{name: "GitHub, ghe.com", spec: githubSpec, host: "acme.ghe.com", want: want{owns: true}},
		{name: "GitHub, gitlab.com", spec: githubSpec, host: "gitlab.com"},
		{name: "GitLab, gitlab.com", spec: gitlabSpec, host: "gitlab.com", want: want{owns: true}},
		{name: "GitLab, ghe.com", spec: gitlabSpec, host: "acme.ghe.com"},
		{name: "GitLab, self-managed", spec: gitlabSpec, host: "gitlab.corp.io"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.owns, tt.spec.ownsHost(tt.host))
		})
	}
}

func TestProviderSpecFactory(t *testing.T) {
	t.Parallel()
	type want struct {
		error    assert.ErrorAssertionFunc
		analyzer Analyzer
	}
	tests := []struct {
		name   string
		spec   providerSpec
		target target
		want   want
	}{
		{
			name:   "github",
			spec:   githubSpec,
			target: target{host: "github.example.com", path: "o/r"},
			want:   want{error: assert.NoError, analyzer: &github.Analyzer{}},
		},
		{
			name:   "github path too long",
			spec:   githubSpec,
			target: target{host: "github.com", path: "o/r/x"},
			want:   want{error: errorContains("a GitHub target is")},
		},
		{
			name:   "gitlab",
			spec:   gitlabSpec,
			target: target{host: "code.corp.io", path: "g/p"},
			want:   want{error: assert.NoError, analyzer: &gitlab.Analyzer{}},
		},
		{
			name:   "gitlab path too short",
			spec:   gitlabSpec,
			target: target{host: "gitlab.com", path: "p"},
			want:   want{error: errorContains("a GitLab target is")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := tt.spec.factory(&analyzeCommand{log: new(zerolog.Nop()), target: tt.target}, config.Default())
			tt.want.error(t, err)
			if tt.want.analyzer == nil {
				assert.Nil(t, got)
				return
			}
			assert.IsType(t, tt.want.analyzer, got)
		})
	}
}
