package github

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sync/errgroup"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/shared/refpattern"
	configrepository "github.com/getplumber/plumber/v1/internal/config/github/repository"
	providergithub "github.com/getplumber/plumber/v1/internal/provider/github"
)

const (
	maxRefs = 10 * pageSize

	branchPrefix = "refs/heads/"
	tagPrefix    = "refs/tags/"

	byName = "field:ALPHABETICAL,direction:ASC"
	byDate = "field:TAG_COMMIT_DATE,direction:DESC"

	refFields     = "prefix name"
	branchFields  = refFields + " refUpdateRule { allowsForcePushes requiresCodeOwnerReviews } rules(first:100) { nodes { type parameters { ... on PullRequestParameters { requireCodeOwnerReview } } } }"
	rulesetFields = "enforcement conditions { refName { include exclude } } rules(first:100) { nodes { type } }"

	branchesSection = "branches"
	rulesetsSection = "rulesets"
	tagsSection     = "tags"
	defaultBranch   = "default"
)

type refAnswer struct {
	model.Branch

	Prefix string                     `json:"prefix"`
	Rules  page[model.RepositoryRule] `json:"rules"`
}

func (r refAnswer) path() string { return r.Prefix + r.Name }

func (r refAnswer) branch() model.Branch {
	b := r.Branch
	b.Name, b.Rules = strings.TrimPrefix(r.path(), branchPrefix), append([]model.RepositoryRule{}, r.Rules.Nodes...)
	return b
}

type rulesetAnswer struct {
	model.Ruleset

	Rules page[model.RepositoryRule] `json:"rules"`
}

var tagRulesets = listing{
	connection: func(*batch, string) string { return "rulesets(includeParents:true,targets:[TAG]" },
	fields:     rulesetFields,
}

func search(kind, prefix, order, fields string, limit int) listing {
	dir, start := "", prefix
	if i := strings.LastIndexByte(prefix, '/'); i >= 0 {
		dir, start = prefix[:i+1], prefix[i+1:]
	}
	return listing{fields: fields, limit: limit, connection: func(b *batch, alias string) string {
		return fmt.Sprintf("refs(refPrefix:%s,query:%s,orderBy:{%s}", b.variable("prefix_"+alias, "String!", kind+dir), b.variable("start_"+alias, "String!", start), order)
	}}
}

type settings struct {
	in analyzer.Input

	branchNames, branchSearches []string
	tagNames, tagSearches       []string
	tagLimit                    int

	once  sync.Once
	s     *providergithub.Session
	first sections
	err   error
}

func newSettings(in analyzer.Input, cfg configrepository.Protection) *settings {
	r := &settings{in: in, tagLimit: maxRefs}
	r.branchNames, r.branchSearches = split(cfg.Branches.NamePatterns)
	patterns := refpattern.TagPatterns(cfg.Tags.NamePatterns)
	r.tagNames, r.tagSearches = split(patterns)
	if len(patterns) == 0 {
		r.tagSearches, r.tagLimit = []string{""}, 1
	}
	return r
}

func split(patterns []string) (names, searches []string) {
	var wildcards []string
	for _, p := range patterns {
		if refpattern.Wildcard(p) {
			wildcards = append(wildcards, p)
		} else if p != "" {
			names = append(names, p)
		}
	}
	return names, refpattern.Searches(wildcards)
}

func (r *settings) read(ctx context.Context) error {
	r.once.Do(func() {
		if r.s, r.err = session(ctx, r.in); r.err != nil {
			return
		}
		b := &batch{variables: map[string]any{}}
		openSection(b, r.s, branchesSection)
		fmt.Fprintf(&b.fields, "%s: defaultBranchRef { %s } ", defaultBranch, branchFields)
		named(b, "branch", branchPrefix, r.branchNames, branchFields)
		tagRulesets.ask(b, r.s, rulesetsSection, nil, pageSize)
		openSection(b, r.s, tagsSection)
		b.fields.WriteString("name ")
		named(b, "tag", tagPrefix, r.tagNames, refFields)
		for i, prefix := range r.tagSearches {
			r.tagSearch(prefix).ask(b, r.s, tagsSection+strconv.Itoa(i), nil, pageSize)
		}
		r.first = send[json.RawMessage](ctx, r.s.GraphQL, b)
	})
	return r.err
}

func named(b *batch, kind, prefix string, names []string, fields string) {
	for i, name := range names {
		alias := kind + strconv.Itoa(i)
		fmt.Fprintf(&b.fields, "%s: ref(qualifiedName:%s) { %s } ", alias, b.variable(alias, "String!", prefix+name), fields)
	}
	b.fields.WriteString("}\n")
}

func (r *settings) tagSearch(prefix string) listing {
	return search(tagPrefix, prefix, byDate, refFields, r.tagLimit)
}

func (r *settings) branches(ctx context.Context) (string, []model.Branch, error) {
	found := make([][]refAnswer, len(r.branchSearches))
	var main string
	var refs map[string]*refAnswer
	var g errgroup.Group
	g.SetLimit(parallelQueries)
	g.Go(func() error {
		if err := r.read(ctx); err != nil {
			return err
		}
		got, err := section[map[string]*refAnswer](r.first, branchesSection)
		if err != nil {
			return err
		}
		refs = *got
		if ref := refs[defaultBranch]; ref != nil {
			main = ref.branch().Name
		}
		return nil
	})
	for i, prefix := range r.branchSearches {
		g.Go(func() error {
			s, err := session(ctx, r.in)
			if err != nil {
				return err
			}
			list, more, err := list[refAnswer](ctx, s, search(branchPrefix, prefix, byName, branchFields, maxRefs))
			if more {
				r.in.Degraded.NotRead(fmt.Sprintf("the branches whose name has %q", prefix), fmt.Sprintf("only the first %d are checked", maxRefs))
			}
			found[i] = list
			return err
		})
	}
	if err := g.Wait(); err != nil {
		return "", nil, err
	}
	branches := map[string]model.Branch{}
	for _, ref := range slices.Concat(found...) {
		branches[ref.path()] = ref.branch()
	}
	for _, ref := range refs {
		if ref != nil {
			branches[ref.path()] = ref.branch()
		}
	}
	return main, slices.SortedFunc(maps.Values(branches), func(a, b model.Branch) int { return cmp.Compare(a.Name, b.Name) }), nil
}

func (r *settings) rulesets(ctx context.Context) ([]model.Ruleset, error) {
	if err := r.read(ctx); err != nil {
		return nil, err
	}
	first, err := listed[rulesetAnswer](r.first, rulesetsSection)
	if err != nil {
		return nil, err
	}
	found, _, err := following(ctx, r.s, tagRulesets, first)
	if err != nil {
		return nil, err
	}
	out := make([]model.Ruleset, 0, len(found))
	for _, f := range found {
		f.Ruleset.Rules = f.Rules.Nodes
		out = append(out, f.Ruleset)
	}
	return out, nil
}

func (r *settings) tags(ctx context.Context) ([]string, error) {
	if err := r.read(ctx); err != nil {
		return nil, err
	}
	names, err := section[map[string]json.RawMessage](r.first, tagsSection)
	if err != nil {
		return nil, err
	}
	var tags []string
	for i, name := range r.tagNames {
		if string((*names)["tag"+strconv.Itoa(i)]) != "null" {
			tags = append(tags, name)
		}
	}
	found := make([][]string, len(r.tagSearches))
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(parallelQueries)
	for i, prefix := range r.tagSearches {
		g.Go(func() error {
			first, err := listed[refAnswer](r.first, tagsSection+strconv.Itoa(i))
			if err != nil {
				return err
			}
			refs, more, err := following(ctx, r.s, r.tagSearch(prefix), first)
			for _, ref := range refs {
				if name := strings.TrimPrefix(ref.path(), tagPrefix); strings.HasPrefix(name, prefix) {
					found[i] = append(found[i], name)
				}
			}
			switch {
			case !more || r.tagLimit < maxRefs:
			case len(found[i]) == 0:
				r.in.Degraded.NotRead(fmt.Sprintf("the tags whose name starts with %q", prefix), fmt.Sprintf("none is in the %d most recent tags with %q in their name", maxRefs, prefix))
			default:
				r.in.Log.Debug().Msgf("github: only the %d most recent tags with %q in their name are checked", maxRefs, prefix)
			}
			return err
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	tags = append(tags, slices.Concat(found...)...)
	slices.Sort(tags)
	return slices.Compact(tags), nil
}
