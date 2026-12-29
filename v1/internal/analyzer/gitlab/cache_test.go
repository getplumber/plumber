package gitlab

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

func TestReaderCacheSettings(t *testing.T) {
	t.Parallel()
	type want struct {
		settings *model.CacheSettings
		err      error
	}
	tests := []struct {
		name    string
		project string
		want    want
	}{
		{name: "separate", project: `{"id": 1, "default_branch": "main", "build_git_strategy": "fetch", "ci_separated_caches": true}`, want: want{settings: &model.CacheSettings{SeparatedCaches: true}}},
		{name: "shared", project: `{"id": 1, "default_branch": "main", "build_git_strategy": "clone", "ci_separated_caches": false}`, want: want{settings: &model.CacheSettings{}}},
		{name: "a token GitLab doesn't show them to", project: `{"id": 1, "default_branch": "main"}`, want: want{err: errMissingRight}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, _ := server(t, withRoutes(map[string]route{projectPath: {body: tt.project}}))
			settings, err := testReader(t, srv, &bytes.Buffer{}).cacheSettings()
			assert.Equal(t, tt.want, want{settings: settings, err: err})
		})
	}
}
