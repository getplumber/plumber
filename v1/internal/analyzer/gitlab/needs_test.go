package gitlab

import (
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/check"
)

func TestNeeds(t *testing.T) {
	t.Parallel()
	assert.Equal(t, check.Need{Name: "pipeline", Offline: true}, pipeline)
	assert.Equal(t, check.Need{Name: "variables"}, variables)
	assert.Equal(t, check.Need{Name: "project"}, project)
}

func TestFetchedDocument(t *testing.T) {
	t.Parallel()
	type want struct {
		error   assert.ErrorAssertionFunc
		project *model.Project
	}
	tests := []struct {
		name    string
		fetched fetched
		want    want
	}{
		{
			name:    "the project goes on the document",
			fetched: fetched{pipeline: resolved("build:\n  script: x\n"), project: &model.Project{Path: "acme/app"}},
			want:    want{error: assert.NoError, project: &model.Project{Path: "acme/app"}},
		},
		{
			name:    "no project, offline or not needed",
			fetched: fetched{pipeline: resolved("build:\n  script: x\n")},
			want:    want{error: assert.NoError},
		},
		{
			name:    "a pipeline that doesn't parse",
			fetched: fetched{pipeline: resolved("[")},
			want:    want{error: assert.Error},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc, err := tt.fetched.document(analyzer.Input{Log: zerolog.Nop()}, "gitlab")
			tt.want.error(t, err)
			if err != nil {
				return
			}
			require.NotNil(t, doc)
			assert.Equal(t, tt.want.project, doc.Project)
		})
	}
}
