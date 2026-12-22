package gitlab

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	gitlab "gitlab.com/gitlab-org/api/client-go"
	"golang.org/x/sync/errgroup"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

const maxTags = 10 * perPage

var errTooManyProtectedTags = fmt.Errorf("the project has %d protected tags or more", maxTags)

func collectAtMost[T any](list func(gitlab.PaginationOptionFunc) ([]T, *gitlab.Response, error), n int) (items []T, reached bool, err error) {
	for v, err := range gitlab.Scan2(list) {
		if err != nil {
			return nil, false, err
		}
		items = append(items, v)
		if len(items) == n {
			return items, true, nil
		}
	}
	return items, false, nil
}

func (r *reader) protectedBranches(ctx context.Context) ([]model.BranchRule, error) {
	list, err := collect(func(p gitlab.PaginationOptionFunc) ([]*gitlab.ProtectedBranch, *gitlab.Response, error) {
		opt := &gitlab.ListProtectedBranchesOptions{Page: 1, PerPage: perPage}
		return r.s.API.ProtectedBranches.ListProtectedBranches(r.s.Project.ID, opt, gitlab.WithContext(ctx), p)
	})
	if err != nil {
		return nil, err
	}
	out := make([]model.BranchRule, 0, len(list))
	for _, b := range list {
		out = append(out, model.BranchRule{
			Pattern:                   wildcardGlob(b.Name),
			AllowForcePush:            b.AllowForcePush,
			CodeOwnerApprovalRequired: b.CodeOwnerApprovalRequired,
			PushLevels:                branchLevels(b.PushAccessLevels),
			MergeLevels:               branchLevels(b.MergeAccessLevels),
		})
	}
	return out, nil
}

func branchLevels(list []*gitlab.BranchAccessDescription) []int {
	out := []int{}
	for _, a := range list {
		if a != nil {
			out = append(out, int(a.AccessLevel))
		}
	}
	return out
}

func (r *reader) branches(ctx context.Context, patterns []string) ([]string, error) {
	var mu sync.Mutex
	names := map[string]bool{}
	var g errgroup.Group
	g.SetLimit(parallelReads)
	for _, prefix := range searches(append(slices.Clone(patterns), r.s.Project.DefaultBranch)) {
		g.Go(func() error {
			list, err := collect(func(p gitlab.PaginationOptionFunc) ([]*gitlab.Branch, *gitlab.Response, error) {
				opt := &gitlab.ListBranchesOptions{Page: 1, PerPage: perPage}
				if prefix != "" {
					opt.Search = new("^" + prefix)
				}
				return r.s.API.Branches.ListBranches(r.s.Project.ID, opt, gitlab.WithContext(ctx), p)
			})
			mu.Lock()
			defer mu.Unlock()
			for _, b := range list {
				names[b.Name] = true
			}
			return err
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	return slices.Sorted(maps.Keys(names)), nil
}

func searches(patterns []string) []string {
	prefixes := make([]string, 0, len(patterns))
	for _, p := range patterns {
		if p == "" {
			continue
		}
		prefix := p
		if i := strings.IndexAny(p, `*?[{\^$`); i >= 0 {
			prefix = p[:i]
		}
		if prefix == "" {
			return []string{""}
		}
		prefixes = append(prefixes, prefix)
	}
	slices.Sort(prefixes)
	var out []string
	for _, p := range prefixes {
		if len(out) == 0 || !strings.HasPrefix(p, out[len(out)-1]) {
			out = append(out, p)
		}
	}
	return out
}

func (r *reader) protectedTags(ctx context.Context) ([]model.TagRule, error) {
	list, reached, err := collectAtMost(func(p gitlab.PaginationOptionFunc) ([]*gitlab.ProtectedTag, *gitlab.Response, error) {
		opt := &gitlab.ListProtectedTagsOptions{Page: 1, PerPage: perPage}
		return r.s.API.ProtectedTags.ListProtectedTags(r.s.Project.ID, opt, gitlab.WithContext(ctx), p)
	}, maxTags)
	switch {
	case err != nil:
		return nil, err
	case reached:
		return nil, errTooManyProtectedTags
	}
	out := make([]model.TagRule, 0, len(list))
	for _, t := range list {
		rule := model.TagRule{Pattern: wildcardGlob(t.Name), CreateLevels: []int{}}
		for _, a := range t.CreateAccessLevels {
			if a != nil && a.UserID == 0 && a.GroupID == 0 && a.DeployKeyID == 0 {
				rule.CreateLevels = append(rule.CreateLevels, int(a.AccessLevel))
			}
		}
		out = append(out, rule)
	}
	return out, nil
}

func (r *reader) tags(ctx context.Context, patterns []string) ([]string, error) {
	limit := maxTags
	if len(patterns) == 0 {
		limit = 1
	}
	list, reached, err := collectAtMost(func(p gitlab.PaginationOptionFunc) ([]*gitlab.Tag, *gitlab.Response, error) {
		opt := &gitlab.ListTagsOptions{Page: 1, PerPage: int64(min(perPage, limit)), OrderBy: new("updated"), Sort: new("desc")}
		return r.s.API.Tags.ListTags(r.s.Project.ID, opt, gitlab.WithContext(ctx), p)
	}, limit)
	if err != nil {
		return nil, err
	}
	if reached && limit == maxTags {
		r.log.Debug().Msgf("gitlab: only the %d most recent tags are checked", maxTags)
	}
	out := make([]string, 0, len(list))
	for _, t := range list {
		out = append(out, t.Name)
	}
	return out, nil
}

func wildcardGlob(wildcard string) string {
	var b strings.Builder
	for _, r := range wildcard {
		switch r {
		case '*':
			b.WriteString("**")
		case '\\', '?', '[', ']', '{', '}':
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
