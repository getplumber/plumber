package github

import (
	"maps"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/report"
)

func TestImportReaderAnonymous(t *testing.T) {
	t.Parallel()
	sha := strings.Repeat("a", 40)
	const (
		refs       = "github.com/acme/a/info/refs?service=git-upload-pack"
		facts      = "api.github.com/repos/acme/a"
		advisories = "api.github.com/advisories?ecosystem=actions&affects=acme%2Fa&per_page=100"
	)
	files := publicAPI{
		refs: refList(sha + " refs/tags/v1.2.0"), facts: `{"stargazers_count": 7}`,
		"raw.githubusercontent.com/acme/a/" + sha + "/action.yml": "runs: {using: composite}\n",
	}
	with := func(address, body string) publicAPI {
		out := publicAPI{address: body}
		maps.Copy(out, files)
		return out
	}
	type want struct {
		actions    int
		advisories []string
		categories map[string][]string
		tag        string
		degraded   []report.Degradation
	}
	tests := []struct {
		name string
		api  publicAPI
		want want
	}{
		{
			name: "a public action, its advisories and its version",
			api: with(advisories, `[{"ghsa_id": "GHSA-1", "withdrawn_at": null, "cwes": [{"cwe_id": "CWE-94"}], "vulnerabilities": [
				{"package": {"ecosystem": "actions", "name": "Acme/a"}, "vulnerable_version_range": "< 2"},
				{"package": {"ecosystem": "npm", "name": "acme/a"}, "vulnerable_version_range": "< 9"}]}]`),
			want: want{actions: 1, advisories: []string{"GHSA-1 < 2"}, categories: map[string][]string{"GHSA-1": {"CWE-94"}}, tag: "v1.2.0"},
		},
		{
			name: "advisories refused",
			api:  files,
			want: want{actions: 1, categories: map[string][]string{}, degraded: []report.Degradation{{Subject: "the advisories of acme/a", Reason: "call failed (404)"}}},
		},
		{
			name: "an action that isn't public",
			api:  publicAPI{advisories: `[]`},
			want: want{categories: map[string][]string{}, degraded: []report.Degradation{{Subject: "the action acme/a@" + sha, Reason: "needs a token"}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			client, _ := tt.api.client(t)
			in := analyzer.Input{
				Log: zerolog.Nop(), Provider: client, Degraded: &analyzer.Degraded{},
				Files: fstest.MapFS{model.WorkflowsDir + "/ci.yml": {Data: []byte(ciWorkflow("acme/a@" + sha))}},
			}
			doc, err := Load(in.Files)
			require.NoError(t, err)
			require.NoError(t, newImporter(in, doc, reading(need.Repositories, need.Revisions, need.Advisories)).run(t.Context()))
			var found []string
			for _, v := range doc.ImportData.Vulnerabilities["acme/a"] {
				found = append(found, v.Advisory.GhsaID+" "+v.VulnerableVersionRange)
			}
			assert.Len(t, doc.Imports.Actions, tt.want.actions)
			assert.Equal(t, tt.want.advisories, found)
			assert.Equal(t, tt.want.categories, doc.ImportData.Categories)
			assert.Equal(t, tt.want.tag, doc.ImportData.Tags[document.TagKey("acme/a", sha)])
			assert.Equal(t, tt.want.degraded, in.Degraded.List())
		})
	}
}
