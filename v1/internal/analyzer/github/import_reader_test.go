package github

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/report"
)

func reading(needs ...check.Need) []check.Control {
	return []check.Control{{Name: "actions", Checks: []check.Check{check.Check{Name: "one"}.WithNeeds(needs...)}}}
}

func vulnerable(name, id string) model.SecurityVulnerability {
	v := model.SecurityVulnerability{VulnerableVersionRange: "< 2.0.0"}
	v.Package.Name, v.Advisory.GhsaID = name, id
	return v
}

func TestImportReaderAsks(t *testing.T) {
	t.Parallel()
	sha := strings.Repeat("a", 40)
	type want struct {
		asks []asks
		pins []string
	}
	tests := []struct {
		name  string
		needs []check.Need
		refs  []model.Reference
		want  want
	}{
		{name: "no check reads them", refs: []model.Reference{{Owner: "acme", Repo: "a", Ref: sha}}, want: want{asks: []asks{{}}}},
		{
			name:  "each repository and each ref once",
			needs: []check.Need{need.Repositories, check.Optional(need.Revisions), need.Advisories},
			refs: []model.Reference{
				{Owner: "acme", Repo: "a", Ref: "v1"}, {Owner: "Acme", Repo: "A", Path: "sub", Ref: "v1"},
				{Owner: "acme", Repo: "a", Ref: sha}, {Owner: "acme", Repo: "a", Path: "sub", Ref: sha},
			},
			want: want{
				asks: []asks{{repository: true, revision: true, immutable: true, advisories: true}, {}, {revision: true, immutable: true}, {}},
				pins: []string{"acme/a@" + sha},
			},
		},
		{
			name:  "the source of an action, not of a workflow nor of GitHub's own actions",
			needs: []check.Need{need.Sources},
			refs: []model.Reference{
				{Owner: "acme", Repo: "a", Ref: "v1"}, {Owner: "acme", Repo: "a", Path: "ci.yml", Ref: "v1"},
				{Owner: "Actions", Repo: "cache", Ref: "v1"}, {Owner: "github", Repo: "codeql-action", Path: "init", Ref: "v1"},
			},
			want: want{asks: []asks{{sources: true}, {}, {}, {}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newImportReader(analyzer.Input{}, &document.Document{}, reading(tt.needs...))
			var got []asks
			for _, ref := range tt.refs {
				got = append(got, f.asks(ref))
			}
			var pins []string
			for _, pin := range f.pins {
				pins = append(pins, pin.Revision())
			}
			assert.Equal(t, tt.want.asks, got)
			assert.Equal(t, tt.want.pins, pins)
		})
	}
}

func TestImportReaderEnterprise(t *testing.T) {
	t.Parallel()
	ref := model.Reference{Owner: "acme", Repo: "a", Ref: "v1"}
	type want struct {
		queued asks
		later  asks
		logs   []string
	}
	tests := []struct {
		name  string
		needs []check.Need
		want  want
	}{
		{name: "no check reads them"},
		{
			name:  "what the server doesn't have isn't asked, and the run says so",
			needs: []check.Need{need.Repositories, need.Revisions, need.Advisories},
			want: want{
				queued: asks{repository: true, revision: true},
				later:  asks{repository: true, revision: true},
				logs:   []string{"known_cves finds nothing", "pinned_by_sha also flags their tags"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			f := newImportReader(analyzer.Input{Log: zerolog.New(&logs)}, &document.Document{}, reading(tt.needs...))
			queued := []imported{{ref: ref, asks: f.asks(ref)}}
			f.enterprise(queued)
			assert.Equal(t, tt.want.queued, queued[0].asks)
			assert.Equal(t, tt.want.later, f.asks(model.Reference{Owner: "acme", Repo: "b", Ref: "v1"}))
			assert.Equal(t, len(tt.want.logs), strings.Count(logs.String(), "\n"))
			for _, line := range tt.want.logs {
				assert.Contains(t, logs.String(), line)
			}
		})
	}
}

func TestVulnerabilities(t *testing.T) {
	t.Parallel()
	type want struct {
		vulnerabilities []model.SecurityVulnerability
		error           assert.ErrorAssertionFunc
	}
	tests := []struct {
		name string
		got  answers[repositoryAnswer]
		want want
	}{
		{name: "a failure", got: answers[repositoryAnswer]{err: errors.New("boom")}, want: want{error: errorContains("boom")}},
		{
			name: "those of the repository, in any case",
			got: answers[repositoryAnswer]{found: map[string]*repositoryAnswer{
				"a0": {Nodes: []model.SecurityVulnerability{vulnerable("Acme/A", "GHSA-1"), vulnerable("acme/a/sub", "GHSA-2")}},
			}},
			want: want{vulnerabilities: []model.SecurityVulnerability{vulnerable("Acme/A", "GHSA-1")}, error: assert.NoError},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := vulnerabilities(model.Reference{Owner: "acme", Repo: "a"}, tt.got, "a0")
			tt.want.error(t, err)
			assert.Equal(t, tt.want.vulnerabilities, got)
		})
	}
}

func TestImportReaderAdd(t *testing.T) {
	t.Parallel()
	object := &model.GitObject{Typename: "Commit"}
	answer := &repositoryAnswer{StargazerCount: 3, Object: object}
	both := asks{repository: true, revision: true}
	none := document.ImportData{
		Repositories: map[string]model.Repository{}, Revisions: map[string]document.Revision{},
		Vulnerabilities: map[string][]model.SecurityVulnerability{}, Tags: map[string]string{}, Sources: map[string]*document.Source{},
		Categories: map[string][]string{},
	}
	type want struct {
		data     document.ImportData
		degraded []report.Degradation
	}
	tests := []struct {
		name  string
		asks  asks
		given definition
		want  want
	}{
		{name: "nothing asked", given: definition{answer: answer}, want: want{data: none}},
		{name: "no answer", asks: both, want: want{data: none}},
		{
			name:  "all of them",
			asks:  both,
			given: definition{answer: answer, vulnerabilities: []model.SecurityVulnerability{vulnerable("acme/a", "GHSA-1")}},
			want: want{data: document.ImportData{
				Repositories:    map[string]model.Repository{"acme/a": {StargazerCount: 3}},
				Revisions:       map[string]document.Revision{"acme/a@v1": {Object: object}},
				Vulnerabilities: map[string][]model.SecurityVulnerability{"acme/a": {vulnerable("acme/a", "GHSA-1")}},
				Tags:            map[string]string{},
				Sources:         map[string]*document.Source{},
				Categories:      map[string][]string{},
			}},
		},
		{
			name:  "advisories that aren't read",
			given: definition{advisoriesErr: errors.New("boom")},
			want:  want{data: none, degraded: []report.Degradation{{Subject: "the advisories of acme/a", Reason: "boom"}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc := &document.Document{}
			in := analyzer.Input{Degraded: &analyzer.Degraded{}}
			imp := imported{ref: model.Reference{Owner: "Acme", Repo: "a", Path: "sub", Ref: "v1"}, asks: tt.asks}
			newImportReader(in, doc, nil).add(imp, tt.given)
			assert.Equal(t, tt.want.data, doc.ImportData)
			assert.Equal(t, tt.want.degraded, in.Degraded.List())
		})
	}
}
