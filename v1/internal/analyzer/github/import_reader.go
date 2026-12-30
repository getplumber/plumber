package github

import (
	"fmt"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
)

const (
	repositoryFields    = "isArchived stargazerCount"
	objectFields        = "oid ... on Tag { target { oid ... on Tag { target { oid } } } }"
	vulnerabilityFields = "advisory { ghsaId withdrawnAt } package { name } vulnerableVersionRange"
)

type asks struct {
	repository bool
	revision   bool
	immutable  bool
	advisories bool
	sources    bool
}

func (a asks) fields(ref model.Reference, variable func(name, value string) string) string {
	var out strings.Builder
	if a.repository {
		out.WriteString(" " + repositoryFields)
	}
	if a.revision {
		fmt.Fprintf(&out, " tag: ref(qualifiedName:%s) { target { %s } } branch: ref(qualifiedName:%s) { target { oid } }",
			variable("tag", "refs/tags/"+ref.Ref), objectFields, variable("branch", "refs/heads/"+ref.Ref))
		name := variable("ref", ref.Ref)
		fmt.Fprintf(&out, " object(expression:%s) { __typename }", name)
		if a.immutable {
			fmt.Fprintf(&out, " release(tagName:%s) { immutable }", name)
		}
	}
	return out.String()
}

func vulnerabilities(ref model.Reference, got answers[repositoryAnswer], alias string) ([]model.SecurityVulnerability, error) {
	answer, err := got.of(alias)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(answer.Nodes, func(v model.SecurityVulnerability) bool {
		return !strings.EqualFold(v.Package.Name, ref.Repository())
	}), nil
}

type importReader struct {
	in     analyzer.Input
	doc    *document.Document
	wanted asks
	asked  map[string]bool
	pins   []model.Reference

	sources []sourceFile

	publicRefs  map[string]repositoryRefs
	publicReads attempts
}

func newImportReader(in analyzer.Input, doc *document.Document, controls []check.Control) *importReader {
	doc.ImportData = document.ImportData{
		Repositories: map[string]model.Repository{}, Revisions: map[string]document.Revision{},
		Vulnerabilities: map[string][]model.SecurityVulnerability{}, Tags: map[string]string{},
		Sources: map[string]*document.Source{}, Categories: map[string][]string{},
	}
	return &importReader{
		in: in, doc: doc, asked: map[string]bool{}, publicRefs: map[string]repositoryRefs{},
		wanted: asks{
			repository: check.AnyReads(controls, need.Repositories),
			revision:   check.AnyReads(controls, need.Revisions),
			immutable:  check.AnyReads(controls, need.Revisions),
			advisories: check.AnyReads(controls, need.Advisories),
			sources:    check.AnyReads(controls, need.Sources),
		},
	}
}

func (r *importReader) asks(ref model.Reference) asks {
	first := func(key string) bool {
		seen := r.asked[key]
		r.asked[key] = true
		return !seen
	}
	repository, revision := first(ref.Repository()), first(ref.Revision())
	if r.wanted.advisories && revision && model.IsCommitSHA(ref.Ref) {
		r.pins = append(r.pins, ref)
	}
	return asks{
		repository: repository && r.wanted.repository,
		advisories: repository && r.wanted.advisories,
		revision:   revision && r.wanted.revision,
		immutable:  revision && r.wanted.immutable,
		sources:    r.wanted.sources && scansSource(ref),
	}
}

func (r *importReader) enterprise(queued []imported) {
	if r.wanted.advisories {
		r.in.Log.Warn().Msg("github: GitHub Enterprise Server, the advisories of the actions aren't read, so known_cves finds nothing")
	}
	if r.wanted.immutable {
		r.in.Log.Warn().Msg("github: GitHub Enterprise Server, the immutable releases aren't read, so pinned_by_sha also flags their tags")
	}
	r.wanted.advisories, r.wanted.immutable = false, false
	for n := range queued {
		queued[n].asks.advisories, queued[n].asks.immutable = false, false
	}
}

func (r *importReader) add(imp imported, d definition) {
	switch {
	case d.answer == nil || !imp.asks.repository:
	case d.answer.repositoryErr != nil:
		r.in.Degraded.NotRead("the stars and the archived state of "+imp.ref.Repository(), reason(d.answer.repositoryErr))
	default:
		r.doc.ImportData.Repositories[imp.ref.Repository()] = d.answer.Repository
	}
	if d.answer != nil && imp.asks.revision {
		r.doc.ImportData.Revisions[imp.ref.Revision()] = document.NewRevision(d.answer.Revision)
	}
	if d.advisoriesErr != nil {
		r.in.Degraded.NotRead("the advisories of "+imp.ref.Repository(), reason(d.advisoriesErr))
	}
	if len(d.vulnerabilities) > 0 {
		r.doc.ImportData.Vulnerabilities[imp.ref.Repository()] = d.vulnerabilities
	}
}
