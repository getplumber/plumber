package github

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/report"
)

func TestImportReaderCategories(t *testing.T) {
	t.Parallel()
	withdrawn := vulnerable("acme/a", "GHSA-3")
	withdrawn.Advisory.WithdrawnAt = "2026-01-01"
	type want struct {
		categories map[string][]string
		degraded   []report.Degradation
		queries    int64
	}
	tests := []struct {
		name            string
		vulnerabilities map[string][]model.SecurityVulnerability
		status          int
		want            want
	}{
		{name: "no advisory, no query", want: want{categories: map[string][]string{}}},
		{
			name: "each advisory once, except a withdrawn one",
			vulnerabilities: map[string][]model.SecurityVulnerability{
				"acme/a": {vulnerable("acme/a", "GHSA-1"), withdrawn}, "acme/b": {vulnerable("acme/b", "GHSA-1"), vulnerable("acme/b", "GHSA-2")},
			},
			want: want{categories: map[string][]string{"GHSA-1": {"CWE-506"}, "GHSA-2": {"CWE-506"}}, queries: 1},
		},
		{
			name:            "a call that fails",
			vulnerabilities: map[string][]model.SecurityVulnerability{"acme/a": {vulnerable("acme/a", "GHSA-1")}},
			status:          http.StatusBadGateway,
			want: want{
				categories: map[string][]string{}, queries: 1,
				degraded: []report.Degradation{{Subject: "the category of the advisory GHSA-1", Reason: "call failed (502)"}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			client, queries := gitHub(t, "github.com", func(vars map[string]string) (data map[string]any, failures []map[string]any) {
				data = map[string]any{}
				for i := range len(vars) {
					data[fmt.Sprintf("a%d", i)] = map[string]any{"cwes": map[string]any{"nodes": []map[string]string{{"cweId": "CWE-506"}}}}
				}
				return data, nil
			}, func(map[string]string) int { return tt.status })
			in := analyzer.Input{Degraded: &analyzer.Degraded{}}
			f := newImportReader(in, &document.Document{}, nil)
			f.doc.ImportData.Vulnerabilities = tt.vulnerabilities
			s, err := client.Session(t.Context())
			require.NoError(t, err)
			f.categories(t.Context(), s)
			assert.Equal(t, tt.want, want{f.doc.ImportData.Categories, in.Degraded.List(), queries.Load()})
		})
	}
}
