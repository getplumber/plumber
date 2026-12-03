package control

import (
	"testing"

	"github.com/getplumber/plumber/configuration"
	"github.com/getplumber/plumber/internal/platform"
)

// TestGitlabCheckoutIsAnalyzed guards the gate on reading GitLab files
// (mise files, the local CI file) from the working tree: only when the
// checkout holds the analyzed ref. A local --branch run names another ref,
// so reading the working tree would judge the wrong files.
func TestGitlabCheckoutIsAnalyzed(t *testing.T) {
	engaged := &platform.RunContext{Context: &platform.ProjectContext{}}
	cases := []struct {
		name  string
		conf  configuration.Configuration
		ci    bool
		ciRef string
		want  bool
	}{
		{name: "local run, no branch", conf: configuration.Configuration{IsLocalProject: true}, want: true},
		{name: "local run with --branch", conf: configuration.Configuration{IsLocalProject: true, Branch: "feature"}, want: false},
		{name: "remote run, no platform run", conf: configuration.Configuration{}, want: false},
		{
			name:  "platform run, checkout at the analyzed ref",
			conf:  configuration.Configuration{PlatformRun: engaged, CheckoutIsAnalyzedProject: true, Branch: "main"},
			ci:    true,
			ciRef: "main",
			want:  true,
		},
		{
			name:  "platform run, checkout at another ref",
			conf:  configuration.Configuration{PlatformRun: engaged, CheckoutIsAnalyzedProject: true, Branch: "other"},
			ci:    true,
			ciRef: "main",
			want:  false,
		},
		{
			name: "platform run outside CI",
			conf: configuration.Configuration{PlatformRun: engaged, CheckoutIsAnalyzedProject: true, Branch: "main"},
			want: false,
		},
		{
			name:  "platform run, checkout of another project",
			conf:  configuration.Configuration{PlatformRun: engaged, Branch: "main"},
			ci:    true,
			ciRef: "main",
			want:  false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ci := "false"
			if tc.ci {
				ci = "true"
			}
			t.Setenv("CI", ci)
			t.Setenv("CI_COMMIT_REF_NAME", tc.ciRef)
			if got := gitlabCheckoutIsAnalyzed(&tc.conf); got != tc.want {
				t.Errorf("gitlabCheckoutIsAnalyzed = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestGitlabInstanceHost(t *testing.T) {
	cases := []struct {
		name      string
		gitlabURL string
		want      string
	}{
		{name: "https_gitlab_com", gitlabURL: "https://gitlab.com", want: "gitlab.com"},
		{name: "trailing_slash_stripped", gitlabURL: "https://gitlab.com/", want: "gitlab.com"},
		{name: "http_scheme", gitlabURL: "http://gitlab.example.com", want: "gitlab.example.com"},
		{name: "port_preserved", gitlabURL: "https://gitlab.example.com:8443", want: "gitlab.example.com:8443"},
		{name: "no_scheme_passthrough", gitlabURL: "gitlab.com", want: "gitlab.com"},
		{name: "empty", gitlabURL: "", want: ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := gitlabInstanceHost(tc.gitlabURL); got != tc.want {
				t.Errorf("gitlabInstanceHost(%q) = %q, want %q", tc.gitlabURL, got, tc.want)
			}
		})
	}
}

func TestIsGitlabSaaS(t *testing.T) {
	cases := []struct {
		name      string
		gitlabURL string
		want      bool
	}{
		{name: "https_gitlab_com", gitlabURL: "https://gitlab.com", want: true},
		{name: "trailing_slash", gitlabURL: "https://gitlab.com/", want: true},
		{name: "self_hosted", gitlabURL: "https://gitlab.example.com", want: false},
		{name: "http_scheme", gitlabURL: "http://gitlab.com", want: true},
		{name: "empty", gitlabURL: "", want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isGitlabSaaS(tc.gitlabURL); got != tc.want {
				t.Errorf("isGitlabSaaS(%q) = %v, want %v", tc.gitlabURL, got, tc.want)
			}
		})
	}
}
