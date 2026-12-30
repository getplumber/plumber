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

type facts struct {
	in     analyzer.Input
	doc    *document.Document
	wanted asks
	asked  map[string]bool
	pins   []model.Reference

	sources []sourceFile
}

func newFacts(in analyzer.Input, doc *document.Document, controls []check.Control) *facts {
	doc.Facts = document.Facts{
		Repositories: map[string]model.Repository{}, Revisions: map[string]document.Revision{},
		Vulnerabilities: map[string][]model.SecurityVulnerability{}, Tags: map[string]string{},
		Sources: map[string]*document.Source{}, Categories: map[string][]string{},
	}
	return &facts{
		in: in, doc: doc, asked: map[string]bool{},
		wanted: asks{
			repository: check.AnyReads(controls, need.Repositories),
			revision:   check.AnyReads(controls, need.Revisions),
			immutable:  check.AnyReads(controls, need.Revisions),
			advisories: check.AnyReads(controls, need.Advisories),
			sources:    check.AnyReads(controls, need.Sources),
		},
	}
}

func (f *facts) asks(ref model.Reference) asks {
	first := func(key string) bool {
		seen := f.asked[key]
		f.asked[key] = true
		return !seen
	}
	repository, revision := first(ref.Repository()), first(ref.Revision())
	if f.wanted.advisories && revision && model.IsCommitSHA(ref.Ref) {
		f.pins = append(f.pins, ref)
	}
	return asks{
		repository: repository && f.wanted.repository,
		advisories: repository && f.wanted.advisories,
		revision:   revision && f.wanted.revision,
		immutable:  revision && f.wanted.immutable,
		sources:    f.wanted.sources && scansSource(ref),
	}
}

func (f *facts) enterprise(queued []imported) {
	if f.wanted.advisories {
		f.in.Log.Warn().Msg("github: GitHub Enterprise Server, the advisories of the actions aren't read, so known_cves finds nothing")
	}
	if f.wanted.immutable {
		f.in.Log.Warn().Msg("github: GitHub Enterprise Server, the immutable releases aren't read, so pinned_by_sha also flags their tags")
	}
	f.wanted.advisories, f.wanted.immutable = false, false
	for n := range queued {
		queued[n].asks.advisories, queued[n].asks.immutable = false, false
	}
}

func (f *facts) add(imp imported, d definition) {
	if d.answer != nil && imp.asks.repository {
		f.doc.Facts.Repositories[imp.ref.Repository()] = d.answer.Repository
	}
	if d.answer != nil && imp.asks.revision {
		f.doc.Facts.Revisions[imp.ref.Revision()] = document.NewRevision(d.answer.Revision)
	}
	if d.advisoriesErr != nil {
		f.in.Degraded.NotRead("the advisories of "+imp.ref.Repository(), reason(d.advisoriesErr))
	}
	if len(d.vulnerabilities) > 0 {
		f.doc.Facts.Vulnerabilities[imp.ref.Repository()] = d.vulnerabilities
	}
}
