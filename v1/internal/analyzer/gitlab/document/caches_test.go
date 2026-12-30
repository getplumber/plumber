package document

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

func TestCachesOf(t *testing.T) {
	t.Parallel()
	stored := model.CacheFacts{File: "ci.yml", Line: 3, Name: "npm", Stored: true}
	type want struct {
		caches []Cache
	}
	tests := []struct {
		name  string
		cache model.Cache
		want  want
	}{
		{name: "protected", cache: model.Cache{Policy: "pull", Plumber: stored}, want: want{caches: []Cache{{Name: "npm", FallbackKeys: []string{}, Policy: "pull", File: "ci.yml", Line: 3}}}},
		{
			name:  "unprotected, at its own line",
			cache: model.Cache{Unprotect: &model.Keyword{Value: "true", File: "b.yml", Line: 9}, FallbackKeys: []string{"x"}, Plumber: stored},
			want:  want{caches: []Cache{{Name: "npm", FallbackKeys: []string{"x"}, Unprotected: true, File: "b.yml", Line: 9}}},
		},
		{name: "unprotect: false", cache: model.Cache{Unprotect: &model.Keyword{Value: "false"}, Plumber: stored}, want: want{caches: []Cache{{Name: "npm", FallbackKeys: []string{}, File: "ci.yml", Line: 3}}}},
		{name: "no file to keep", cache: model.Cache{Plumber: model.CacheFacts{Name: "npm"}}, want: want{caches: []Cache{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{caches: CachesOf(model.Job{Caches: []model.Cache{tt.cache}})})
		})
	}
}
