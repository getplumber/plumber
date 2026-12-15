package analyze

import (
	"cmp"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDetectProvider(t *testing.T) {
	t.Parallel()

	type want struct {
		provider string
		err      string
	}
	ambiguous := func(host string) string {
		return "can't tell the provider of " + host + ": pass --provider github or --provider gitlab"
	}
	tests := []struct {
		name     string
		flag     string
		source   string
		host     string
		sections []string
		want     want
	}{
		{name: "github.com", host: "github.com", want: want{provider: "github"}},
		{name: "gitlab.com", host: "gitlab.com", want: want{provider: "gitlab"}},
		{name: "ghe.com", host: "octocorp.ghe.com", want: want{provider: "github"}},
		{name: "gitlab in the host", host: "gitlab.example.com", want: want{provider: "gitlab"}},
		{name: "github in the host", host: "github.corp.io", want: want{provider: "github"}},
		{name: "github section only", host: "code.corp.io", sections: []string{"github"}, want: want{provider: "github"}},
		{name: "gitlab section only", host: "code.corp.io", sections: []string{"gitlab"}, want: want{provider: "gitlab"}},
		{name: "both sections", host: "code.corp.io", sections: []string{"github", "gitlab"}, want: want{err: ambiguous("code.corp.io")}},
		{name: "no section", host: "code.corp.io", want: want{err: ambiguous("code.corp.io")}},
		{name: "both names in the host", host: "gitlab.github.corp", want: want{err: ambiguous("gitlab.github.corp")}},
		{name: "flag in mixed case", flag: "GitLab", host: "code.corp.io", want: want{provider: "gitlab"}},
		{name: "flag in upper case", flag: "GITHUB", host: "code.corp.io", want: want{provider: "github"}},
		{name: "flag wins over the sections", flag: "github", host: "code.corp.io", sections: []string{"gitlab"}, want: want{provider: "github"}},
		{name: "flag contradicts gitlab.com", flag: "github", host: "gitlab.com", want: want{err: "--provider github contradicts gitlab.com"}},
		{name: "flag contradicts github.com", flag: "gitlab", host: "github.com", want: want{err: "--provider gitlab contradicts github.com"}},
		{name: "flag contradicts ghe.com", flag: "GitLab", host: "octocorp.ghe.com", want: want{err: "--provider gitlab contradicts octocorp.ghe.com"}},
		{name: "flag not supported", flag: "bitbucket", host: "code.corp.io", want: want{err: `--provider must be github or gitlab (got "bitbucket")`}},
		{name: "variable", flag: "gitlab", source: "PLUMBER_ANALYZE_PROVIDER", host: "code.corp.io", want: want{provider: "gitlab"}},
		{
			name:   "variable not supported",
			flag:   "bitbucket",
			source: "PLUMBER_ANALYZE_PROVIDER",
			host:   "code.corp.io",
			want:   want{err: `PLUMBER_ANALYZE_PROVIDER must be github or gitlab (got "bitbucket")`},
		},
		{
			name:   "variable contradicts github.com",
			flag:   "gitlab",
			source: "PLUMBER_ANALYZE_PROVIDER",
			host:   "github.com",
			want:   want{err: "PLUMBER_ANALYZE_PROVIDER gitlab contradicts github.com"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := detectProvider(tt.flag, cmp.Or(tt.source, "--provider"), tt.host, func(key string) bool {
				return slices.Contains(tt.sections, key)
			})
			if tt.want.err != "" {
				assert.EqualError(t, err, tt.want.err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.provider, got)
		})
	}
}

func TestHostProvider(t *testing.T) {
	t.Parallel()

	type want struct {
		provider string
		exact    bool
	}
	tests := []struct {
		name string
		host string
		want want
	}{
		{name: "github.com", host: "github.com", want: want{provider: "github", exact: true}},
		{name: "ghe.com", host: "octocorp.ghe.com", want: want{provider: "github", exact: true}},
		{name: "gitlab.com", host: "gitlab.com", want: want{provider: "gitlab", exact: true}},
		{name: "github in the host", host: "github.corp.io", want: want{provider: "github"}},
		{name: "gitlab in the host", host: "gitlab.example.com", want: want{provider: "gitlab"}},
		{name: "both names", host: "gitlab.github.corp"},
		{name: "neither name", host: "code.corp.io"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			provider, exact := hostProvider(tt.host)
			assert.Equal(t, tt.want, want{provider: provider, exact: exact})
		})
	}
}
