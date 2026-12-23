package github

import (
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
)

func TestNeeds(t *testing.T) {
	t.Parallel()
	type want struct {
		queries  int64
		imports  int
		lockfile bool
	}
	tests := []struct {
		name  string
		reads []string
		want  want
	}{
		{
			name:  "the imports and the facts about them are read once",
			reads: []string{need.Imports.Name, need.Repositories.Name, need.Revisions.Name, need.Advisories.Name},
			want:  want{queries: 1, imports: 1},
		},
		{name: "the lockfile", reads: []string{need.Lockfile.Name}, want: want{lockfile: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			remote := remoteFiles{"acme/a@v1": {"action.yml": "runs: {using: node24}\n"}}
			client, queries := gitHub(t, "github.com", remote.answer, func(map[string]string) int { return 0 })
			in := analyzer.Input{Provider: client, Degraded: &analyzer.Degraded{}, Files: fstest.MapFS{
				".github/workflows/ci.yml": {Data: []byte(ciWorkflow("acme/a@v1"))},
				model.LockfilePath:         {Data: []byte("version: v0.0.3\n")},
			}}
			doc, err := Load(in.Files)
			require.NoError(t, err)
			reads := needs(in, doc, nil)
			for _, name := range tt.reads {
				require.NoError(t, reads[name](t.Context()))
			}
			assert.Equal(t, tt.want.queries, queries.Load())
			assert.Len(t, doc.Imports.Actions, tt.want.imports)
			assert.Equal(t, tt.want.lockfile, doc.Lockfile != nil)
		})
	}
}
