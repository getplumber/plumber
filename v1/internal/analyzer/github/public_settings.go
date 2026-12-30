package github

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/gobwas/glob"
	"golang.org/x/sync/errgroup"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	configrepository "github.com/getplumber/plumber/v1/internal/config/github/repository"
	providergithub "github.com/getplumber/plumber/v1/internal/provider/github"
)

const maxPublicBranches = 10

type publicSettings struct {
	*settings

	scope configrepository.ProtectedBranches
	refs  func() (map[string]string, error)
}

func newPublicSettings(ctx context.Context, s *providergithub.Session, r *settings, scope configrepository.ProtectedBranches) *publicSettings {
	r.s = s
	return &publicSettings{settings: r, scope: scope, refs: sync.OnceValues(func() (map[string]string, error) {
		return s.Public.Refs(ctx, s.Owner, s.Repo)
	})}
}

func (p *publicSettings) names(kind string, wanted func(name string) bool) ([]string, error) {
	refs, err := p.refs()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, ref := range slices.Sorted(maps.Keys(refs)) {
		if name, ok := strings.CutPrefix(ref, kind); ok && !strings.HasSuffix(name, peeled) && wanted(name) {
			out = append(out, name)
		}
	}
	return out, nil
}

func matchesAny(patterns []string) func(name string) bool {
	var globs []*glob.Pattern
	for _, pattern := range patterns {
		if g, err := glob.Compile(pattern); err == nil {
			globs = append(globs, g)
		}
	}
	return func(name string) bool {
		return slices.ContainsFunc(globs, func(g *glob.Pattern) bool { return g.Match(name) })
	}
}

func (p *publicSettings) branches(ctx context.Context) (string, []model.Branch, error) {
	var repository struct {
		DefaultBranch string `json:"default_branch"`
	}
	if err := p.get(ctx, "", &repository); err != nil {
		return "", nil, err
	}
	inScope := matchesAny(p.scope.NamePatterns)
	names, err := p.names(branchPrefix, func(name string) bool {
		return inScope(name) || p.scope.DefaultMustBeProtected && name == repository.DefaultBranch
	})
	if err != nil {
		return "", nil, err
	}
	if len(names) > maxPublicBranches {
		return "", nil, fmt.Errorf("%d branches to read, and a run without a token reads %d at most", len(names), maxPublicBranches)
	}
	out := make([]model.Branch, len(names))
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(parallelQueries)
	for i, name := range names {
		g.Go(func() (err error) {
			out[i], err = p.branch(ctx, name)
			return err
		})
	}
	return repository.DefaultBranch, out, g.Wait()
}

func (p *publicSettings) branch(ctx context.Context, name string) (model.Branch, error) {
	path := "branches/" + providergithub.EscapePath(name)
	var classic struct {
		Protection struct {
			Enabled bool `json:"enabled"`
		} `json:"protection"`
	}
	if err := p.get(ctx, "/"+path, &classic); err != nil {
		return model.Branch{}, err
	}
	if classic.Protection.Enabled {
		return model.Branch{}, errNoToken
	}
	var rules []publicRule
	if err := p.get(ctx, fmt.Sprintf("/rules/%s?per_page=%d", path, pageSize), &rules); err != nil {
		return model.Branch{}, err
	}
	return model.Branch{Name: name, Rules: repositoryRules(rules)}, nil
}

type publicRule struct {
	Type       string `json:"type"`
	Parameters struct {
		RequireCodeOwnerReview bool `json:"require_code_owner_review"`
	} `json:"parameters"`
}

func repositoryRules(rules []publicRule) []model.RepositoryRule {
	out := make([]model.RepositoryRule, len(rules))
	for i, rule := range rules {
		out[i] = model.RepositoryRule{Type: strings.ToUpper(rule.Type), Parameters: model.RuleParameters{RequireCodeOwnerReview: rule.Parameters.RequireCodeOwnerReview}}
	}
	return out
}

func (p *publicSettings) rulesets(ctx context.Context) ([]model.Ruleset, error) {
	list, err := readPages[struct {
		ID int64 `json:"id"`
	}](ctx, p.s, p.s.RepoPath()+"/rulesets?targets=tag&includes_parents=true&per_page="+strconv.Itoa(pageSize))
	if err != nil {
		return nil, err
	}
	out := make([]model.Ruleset, len(list))
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(parallelQueries)
	for i, item := range list {
		g.Go(func() error {
			var answer struct {
				Enforcement string `json:"enforcement"`
				Conditions  struct {
					RefName *model.NameCondition `json:"ref_name"`
				} `json:"conditions"`
				Rules []publicRule `json:"rules"`
			}
			err := p.get(ctx, fmt.Sprintf("/rulesets/%d?includes_parents=true", item.ID), &answer)
			out[i] = model.Ruleset{Enforcement: strings.ToUpper(answer.Enforcement), Conditions: model.RulesetConditions{RefName: answer.Conditions.RefName}, Rules: repositoryRules(answer.Rules)}
			return err
		})
	}
	return out, g.Wait()
}

func (p *publicSettings) tags(context.Context) ([]string, error) {
	names, err := p.names(tagPrefix, func(name string) bool {
		return slices.Contains(p.tagNames, name) || slices.ContainsFunc(p.tagSearches, func(prefix string) bool { return strings.HasPrefix(name, prefix) })
	})
	if p.tagLimit == 1 {
		names = names[:min(len(names), 1)]
	}
	return names, err
}

func (p *publicSettings) get(ctx context.Context, path string, answer any) error {
	return p.s.REST.DoWithContext(ctx, http.MethodGet, p.s.RepoPath()+path, nil, answer)
}
