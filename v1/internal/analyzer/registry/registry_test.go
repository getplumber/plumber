package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/pkg/config"
)

func TestBuild(t *testing.T) {
	t.Parallel()
	type want struct {
		names     []string
		providers []string
		ciMarkers []string
	}
	tests := []struct {
		name string
		cfg  func() *config.Config
		want want
	}{
		{
			name: "the default configuration",
			cfg:  config.Default,
			want: want{names: []string{"github-actions", "gitlab-ci", "mise"}, providers: []string{"github", "gitlab", ""}, ciMarkers: []string{"/.gitlab-ci.yml"}},
		},
		{
			name: "each analyzer reads its own block",
			cfg: func() *config.Config {
				cfg := config.Default()
				cfg.Gitlab.CIFile = "ci/main.yml"
				return cfg
			},
			want: want{names: []string{"github-actions", "gitlab-ci", "mise"}, providers: []string{"github", "gitlab", ""}, ciMarkers: []string{"/ci/main.yml"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var names, providers []string
			all := Build(tt.cfg())
			for _, a := range all {
				names = append(names, a.Name())
				providers = append(providers, a.Provider())
			}
			assert.Equal(t, tt.want.names, names)
			assert.Equal(t, tt.want.providers, providers)
			assert.Equal(t, tt.want.ciMarkers, all[1].Markers())
		})
	}
}

func TestFlags(t *testing.T) {
	t.Parallel()
	got := Flags()
	assert.Equal(t, []analyzer.Flag{{
		Name:        "ci-file",
		Key:         "gitlab.ci_file",
		Usage:       "With --offline, the GitLab CI `file` to read (default: .gitlab-ci.yml)",
		OfflineOnly: "a remote run reads the CI file the GitLab project names",
	}}, got)
}
