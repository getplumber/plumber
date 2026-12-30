package github

import (
	"context"
	"fmt"
	"maps"
	"slices"

	ghapi "github.com/cli/go-gh/v2/pkg/api"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	providergithub "github.com/getplumber/plumber/v1/internal/provider/github"
)

const queryAdvisories = 50

func (r *importReader) categories(ctx context.Context, s *providergithub.Session) {
	if s.Anonymous {
		return
	}
	ids := map[string]bool{}
	for _, vulnerabilities := range r.doc.ImportData.Vulnerabilities {
		for _, v := range vulnerabilities {
			if v.Advisory.WithdrawnAt == "" {
				ids[v.Advisory.GhsaID] = true
			}
		}
	}
	for chunk := range slices.Chunk(slices.Sorted(maps.Keys(ids)), queryAdvisories) {
		r.readCategories(ctx, s.GraphQL, chunk)
	}
}

func (r *importReader) readCategories(ctx context.Context, client *ghapi.GraphQLClient, ids []string) {
	add := func(part []string, got answers[model.Categories]) {
		for i, id := range part {
			answer, err := got.of(advisoriesAlias(i))
			if err != nil {
				r.in.Degraded.NotRead("the category of the advisory "+id, reason(err))
				continue
			}
			r.doc.ImportData.Categories[id] = answer.IDs()
		}
	}
	inHalves(ids, func(part []string) error {
		got := send[model.Categories](ctx, client, categoriesQuery(part))
		if !unfinished(got.err) {
			add(part, got)
		}
		return got.err
	}, func(part []string, err error) { add(part, answers[model.Categories]{err: err}) })
}

func categoriesQuery(ids []string) *batch {
	b := &batch{variables: map[string]any{}}
	for i, id := range ids {
		fmt.Fprintf(&b.fields, "%s: securityAdvisory(ghsaId:%s) { cwes(first:20) { nodes { cweId } } }\n",
			advisoriesAlias(i), b.variable(fmt.Sprintf("advisory%d", i), "String!", id))
	}
	return b
}
