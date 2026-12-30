package uses

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

func TestKnownCVEs(t *testing.T) {
	t.Parallel()
	ck := KnownCVEs(configworkflow.KnownCVEs{})
	assert.Equal(t, "known_cves", ck.Name)
	assert.Equal(t, "github.workflow.uses.known_cves", ck.Policy)
	assert.Equal(t, []check.Need{need.Workflows, need.Imports, need.Advisories}, ck.Needs)
	got, err := ck.Input(&document.Document{})
	require.NoError(t, err)
	assert.Equal(t, cvesInput{References: []document.Reference{}, Versions: map[string]*model.Span{}, Advisories: map[string][]advisory{}}, got)
}

func TestCvesOf(t *testing.T) {
	t.Parallel()
	sha := strings.Repeat("A", 40)
	vulnerable := func(id, affected string) model.SecurityVulnerability {
		v := model.SecurityVulnerability{VulnerableVersionRange: affected}
		v.Advisory.GhsaID = id
		return v
	}
	withdrawn := vulnerable("GHSA-3", "= 1.0.0")
	withdrawn.Advisory.WithdrawnAt = "2026-09-24T00:00:00Z"
	doc := &document.Document{
		Workflows: []*model.Workflow{{Jobs: []model.Job{{Steps: []model.Step{
			{Uses: "acme/safe@v1.0.0"}, {Uses: "acme/a@v1.0.0"}, {Uses: "acme/a@" + sha}, {Uses: "acme/a@main"},
		}}}}},
		ImportData: document.ImportData{
			Vulnerabilities: map[string][]model.SecurityVulnerability{"acme/a": {vulnerable("GHSA-1", "< 2.0.0"), vulnerable("GHSA-2", "~> 2"), withdrawn}},
			Tags:            map[string]string{"acme/a@" + strings.ToLower(sha): "v1.5.0"},
		},
	}
	type want struct {
		revisions  []string
		versions   map[string]*model.Span
		advisories map[string][]advisory
	}
	tests := []struct {
		name string
		doc  *document.Document
		want want
	}{
		{
			name: "versions for the actions with an advisory only, from a tag or from a commit",
			doc:  doc,
			want: want{
				revisions: []string{"acme/safe@v1.0.0", "acme/a@v1.0.0", "acme/a@" + sha, "acme/a@main"},
				versions:  map[string]*model.Span{"acme/a@v1.0.0": model.TagVersions("1.0.0"), "acme/a@" + sha: model.TagVersions("1.5.0")},
				advisories: map[string][]advisory{"acme/a": {
					{ID: "GHSA-1", Affected: []model.Bound{{Operator: "<", Version: model.TagVersions("2.0.0").Low}}, Readable: true},
					{ID: "GHSA-2", Affected: []model.Bound{}},
					{ID: "GHSA-3", Affected: []model.Bound{{Operator: "=", Version: model.TagVersions("1.0.0").Low}}, Readable: true, Withdrawn: true},
				}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := cvesOf(tt.doc)
			var revisions []string
			for _, ref := range got.References {
				revisions = append(revisions, ref.Revision)
			}
			assert.Equal(t, tt.want.revisions, revisions)
			assert.Equal(t, tt.want.versions, got.Versions)
			assert.Equal(t, tt.want.advisories, got.Advisories)
		})
	}
}
