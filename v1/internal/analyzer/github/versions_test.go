package github

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/report"
)

type taggedCommit struct {
	name   string
	commit string
}

type remoteTags map[string][][]taggedCommit

func (r remoteTags) answer(vars map[string]string) (data map[string]any, failures []map[string]any) {
	data = map[string]any{}
	for i := 0; vars[fmt.Sprintf("owner%d", i)] != ""; i++ {
		alias := fmt.Sprintf("r%d", i)
		pages, ok := r[vars[fmt.Sprintf("owner%d", i)]+"/"+vars[fmt.Sprintf("name%d", i)]]
		if !ok {
			data[alias] = nil
			failures = append(failures, map[string]any{"type": "NOT_FOUND", "path": []string{alias}, "message": "Could not resolve"})
			continue
		}
		if len(pages) == 0 {
			data[alias] = nil
			continue
		}
		page := len(vars[fmt.Sprintf("after%d", i)])
		nodes := []any{}
		for _, tag := range pages[page%len(pages)] {
			nodes = append(nodes, map[string]any{"name": tag.name, "target": map[string]string{"__typename": "Commit", "oid": tag.commit}})
		}
		data[alias] = map[string]any{"refs": map[string]any{
			"nodes": nodes, "pageInfo": map[string]any{"hasNextPage": page+1 < len(pages) || len(pages) > maxTagPages, "endCursor": strings.Repeat("x", page+1)},
		}}
	}
	return data, failures
}

func TestImportReaderVersions(t *testing.T) {
	t.Parallel()
	one, two := strings.Repeat("1", 40), strings.Repeat("2", 40)
	pin := func(repo, sha string) model.Reference { return model.Reference{Owner: "acme", Repo: repo, Ref: sha} }
	type want struct {
		tags     map[string]string
		degraded []report.Degradation
		logs     string
		queries  int64
	}
	tests := []struct {
		name   string
		pins   []model.Reference
		remote remoteTags
		status map[int]int
		want   want
	}{
		{name: "no advisory, no query", pins: []model.Reference{pin("safe", one)}, want: want{tags: map[string]string{}}},
		{
			name:   "it stops after the release of the commit",
			pins:   []model.Reference{pin("a", one)},
			remote: remoteTags{"acme/a": {{{"v3.0.0", "x"}}, {{"v2", one}, {"v2.1.0", one}, {"v2.0.0", "y"}}, {{"v1.0.0", "z"}}}},
			want:   want{tags: map[string]string{"acme/a@" + one: "v2.1.0"}, queries: 2},
		},
		{
			name:   "tags of the commit that go on the next page",
			pins:   []model.Reference{pin("a", one)},
			remote: remoteTags{"acme/a": {{{"v2.1.0", one}}, {{"v2.1.1", one}, {"v2.0.0", "y"}}, {{"v1.0.0", "z"}}}},
			want:   want{tags: map[string]string{"acme/a@" + one: "v2.1.1"}, queries: 2},
		},
		{
			name:   "two pins of a repository and another repository, in one query",
			pins:   []model.Reference{pin("a", one), pin("b", one), pin("a", two)},
			remote: remoteTags{"acme/a": {{{"v2.0.0", two}, {"v1.0.0", one}}}, "acme/b": {{{"v5.0.0", one}}}},
			want:   want{tags: map[string]string{"acme/a@" + one: "v1.0.0", "acme/a@" + two: "v2.0.0", "acme/b@" + one: "v5.0.0"}, queries: 1},
		},
		{
			name:   "a commit with no version",
			pins:   []model.Reference{pin("a", one)},
			remote: remoteTags{"acme/a": {{{"latest", one}, {"v1.0.0", "z"}}}},
			want: want{
				tags: map[string]string{"acme/a@" + one: "latest"}, queries: 1,
				logs: "github: no version tag points at acme/a@" + one + ", so its version isn't known and its advisories aren't checked",
			},
		},
		{
			name:   "a list that is too long",
			pins:   []model.Reference{pin("a", one)},
			remote: remoteTags{"acme/a": make([][]taggedCommit, maxTagPages+1)},
			want: want{
				tags: map[string]string{"acme/a@" + one: ""}, queries: maxTagPages,
				logs: "github: no version tag points at acme/a@" + one,
			},
		},
		{
			name:   "a repository that isn't there and one with no answer",
			pins:   []model.Reference{pin("a", one), pin("b", one)},
			remote: remoteTags{"acme/b": {}},
			want: want{
				tags: map[string]string{"acme/a@" + one: "", "acme/b@" + one: ""}, queries: 1,
				degraded: []report.Degradation{
					{Subject: "the tags of acme/a", Reason: "not found, or the token can't read it"},
					{Subject: "the tags of acme/b", Reason: "GitHub gave no answer"},
				},
			},
		},
		{
			name:   "a query GitHub doesn't finish is sent again in halves",
			pins:   []model.Reference{pin("a", one), pin("b", one)},
			remote: remoteTags{"acme/a": {{{"v1.0.0", one}}}, "acme/b": {{{"v2.0.0", one}}}},
			status: map[int]int{len("acme"): http.StatusGatewayTimeout},
			want:   want{tags: map[string]string{"acme/a@" + one: "v1.0.0", "acme/b@" + one: "v2.0.0"}, queries: 3},
		},
		{
			name:   "a call that fails",
			pins:   []model.Reference{pin("a", one)},
			status: map[int]int{0: http.StatusBadGateway},
			want: want{
				tags: map[string]string{"acme/a@" + one: ""}, queries: 1,
				degraded: []report.Degradation{{Subject: "the tags of acme/a", Reason: "call failed (502)"}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			client, queries := gitHub(t, "github.com", tt.remote.answer, func(vars map[string]string) int { return tt.status[len(vars["owner1"])] })
			in := analyzer.Input{Log: zerolog.New(&logs), Degraded: &analyzer.Degraded{}}
			f := newImportReader(in, &document.Document{}, reading(need.Advisories))
			for _, repo := range []string{"acme/a", "acme/b"} {
				f.doc.ImportData.Vulnerabilities[repo] = []model.SecurityVulnerability{vulnerable(repo, "GHSA-1")}
			}
			for _, ref := range tt.pins {
				f.asks(ref)
			}
			s, err := client.Session(t.Context())
			require.NoError(t, err)
			f.versions(t.Context(), s)
			assert.Equal(t, tt.want.tags, f.doc.ImportData.Tags)
			assert.Equal(t, tt.want.degraded, in.Degraded.List())
			assert.Equal(t, tt.want.queries, queries.Load())
			if tt.want.logs == "" {
				assert.Empty(t, logs.String())
			} else {
				assert.Contains(t, logs.String(), tt.want.logs)
			}
		})
	}
}
