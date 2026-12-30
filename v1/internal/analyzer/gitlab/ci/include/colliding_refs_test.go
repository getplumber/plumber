package include

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/internal/config/gitlab"
)

func TestCollidingRefs(t *testing.T) {
	t.Parallel()
	cfg := configgitlab.Default().CI.Include.CollidingRefs
	ck := CollidingRefs(cfg)
	assert.Equal(t, "colliding_refs", ck.Name)
	assert.Equal(t, "gitlab.ci.include.colliding_refs", ck.Policy)
	assert.Equal(t, []check.Need{need.Pipeline, need.IncludeRefs}, ck.Needs)
	doc := &document.Document{CI: &model.Config{}}
	got, err := ck.Input(doc)
	require.NoError(t, err)
	assert.Equal(t, collidingRefsOf(doc), got)
}

func TestCollidingRefsOf(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		ci   *model.Config
		want string
	}{
		{
			name: "each pinned include, in the main file when no file of the project writes it",
			ci: &model.Config{Plumber: model.ConfigFacts{Path: ".gitlab-ci.yml"}, Includes: []model.IncludeEntry{
				{Location: "gitlab.com/c/scan/scan@v1", Ref: "v1", Plumber: model.IncludeEntryFacts{File: "ci/scan.yml", Line: 3, Branch: true, Tag: true}},
				{Location: "/t.yml", Ref: "main"},
				{Location: "Jobs/SAST.gitlab-ci.yml"},
			}},
			want: `{"includes": [
				{"location": "gitlab.com/c/scan/scan@v1", "ref": "v1", "file": "ci/scan.yml", "line": 3, "branch": true, "tag": true},
				{"location": "/t.yml", "ref": "main", "file": ".gitlab-ci.yml", "line": 0, "branch": false, "tag": false}
			]}`,
		},
		{name: "no include", ci: &model.Config{}, want: `{"includes": []}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			data, err := json.Marshal(collidingRefsOf(&document.Document{CI: tt.ci}))
			require.NoError(t, err)
			assert.JSONEq(t, tt.want, string(data))
		})
	}
}
