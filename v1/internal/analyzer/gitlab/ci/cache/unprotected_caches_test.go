package cache

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configci "github.com/getplumber/plumber/v1/internal/config/gitlab/ci"
)

func TestUnprotectedCaches(t *testing.T) {
	t.Parallel()
	type want struct {
		name, policy string
		needs        []check.Need
		input        any
	}
	tests := []struct {
		name string
		jobs []model.Job
		want want
	}{
		{
			name: "the jobs that keep files",
			jobs: []model.Job{{Name: "lint"}, {Name: "publish", Caches: []model.Cache{{Plumber: model.CacheFacts{Name: "npm", Stored: true}}}}},
			want: want{
				name: "unprotected_caches", policy: "gitlab.ci.cache.unprotected_caches",
				needs: []check.Need{need.Pipeline, check.Optional(need.SettingsVariables)},
				input: unprotectedCachesInput{Jobs: []cacheJob{{Name: "publish", Caches: []document.Cache{{Name: "npm", FallbackKeys: []string{}}}}}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ck := UnprotectedCaches(configci.UnprotectedCaches{})
			input, err := ck.Input(&document.Document{CI: &model.Config{Jobs: tt.jobs}})
			require.NoError(t, err)
			assert.Equal(t, tt.want, want{name: ck.Name, policy: ck.Policy, needs: ck.Needs, input: input})
		})
	}
}
