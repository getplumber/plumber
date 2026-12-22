package gitlab

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	gitlab "gitlab.com/gitlab-org/api/client-go"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

const (
	protectedBranchesPath = "/api/v4/projects/1/protected_branches?page=1&per_page=100"
	branchesPath          = "/api/v4/projects/1/repository/branches?page=1&per_page=100"
	protectedTagsPath     = "/api/v4/projects/1/protected_tags?page=1&per_page=100"
	tagsPath              = "/api/v4/projects/1/repository/tags?order_by=updated&page=1&per_page=100&sort=desc"
)

var refused = route{status: http.StatusForbidden, body: `{"message": "403 Forbidden"}`}

func withRoutes(extra map[string]route) map[string]route {
	routes := projectRoutes()
	maps.Copy(routes, extra)
	return routes
}

func TestReaderProtectedBranches(t *testing.T) {
	t.Parallel()
	type want struct {
		rules  []model.BranchRule
		reason string
	}
	tests := []struct {
		name   string
		routes map[string]route
		want   want
	}{
		{
			name: "each rule, its wildcard read as a glob, every access level",
			routes: withRoutes(map[string]route{protectedBranchesPath: {body: `[
			  {"name": "release/*", "allow_force_push": true, "code_owner_approval_required": true,
			   "push_access_levels": [{"access_level": 40}, {"access_level": 30, "user_id": 7}], "merge_access_levels": [{"access_level": 30}]},
			  {"name": "main", "push_access_levels": [], "merge_access_levels": null}
			]`}}),
			want: want{rules: []model.BranchRule{
				{Pattern: "release/**", AllowForcePush: true, CodeOwnerApprovalRequired: true, PushLevels: []int{40, 30}, MergeLevels: []int{30}},
				{Pattern: "main", PushLevels: []int{}, MergeLevels: []int{}},
			}},
		},
		{name: "refused", routes: withRoutes(map[string]route{protectedBranchesPath: refused}), want: want{reason: "missing right"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, _ := server(t, tt.routes)
			rules, err := testReader(t, srv, &bytes.Buffer{}).protectedBranches(t.Context())
			got := want{rules: rules}
			if err != nil {
				got.reason = reason(err)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestBranchLevels(t *testing.T) {
	t.Parallel()
	type want struct {
		levels []int
	}
	tests := []struct {
		name string
		list []*gitlab.BranchAccessDescription
		want want
	}{
		{name: "none", want: want{levels: []int{}}},
		{name: "each level, a missing entry skipped", list: []*gitlab.BranchAccessDescription{{AccessLevel: 0}, nil, {AccessLevel: 40}}, want: want{levels: []int{0, 40}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{levels: branchLevels(tt.list)})
		})
	}
}

func TestReaderBranches(t *testing.T) {
	t.Parallel()
	search := func(s string) string { return branchesPath + "&search=" + s }
	type want struct {
		branches []string
		requests []string
		reason   string
	}
	tests := []struct {
		name     string
		patterns []string
		routes   map[string]route
		want     want
	}{
		{
			name:     "one search per prefix that no other covers",
			patterns: []string{"release/*", "dev", "release/v*"},
			routes: withRoutes(map[string]route{
				search("%5Erelease%2F"): {body: `[{"name": "release/1"}, {"name": "release/v1"}]`},
				search("%5Edev"):        {body: `[{"name": "dev"}, {"name": "dev-x"}]`},
				search("%5Emain"):       {body: `[{"name": "main"}]`},
			}),
			want: want{
				branches: []string{"dev", "dev-x", "main", "release/1", "release/v1"},
				requests: []string{search("%5Erelease%2F"), search("%5Edev"), search("%5Emain")},
			},
		},
		{
			name:     "a pattern that starts with a wildcard lists every branch, once",
			patterns: []string{"main", "*-prod"},
			routes:   withRoutes(map[string]route{branchesPath: {body: `[{"name": "main"}, {"name": "eu-prod"}]`}}),
			want:     want{branches: []string{"eu-prod", "main"}, requests: []string{branchesPath}},
		},
		{
			name:   "no pattern: the default branch, if it exists",
			routes: withRoutes(map[string]route{search("%5Emain"): {body: `[]`}}),
			want:   want{requests: []string{search("%5Emain")}},
		},
		{
			name:     "a failed search",
			patterns: []string{"dev"},
			routes:   withRoutes(map[string]route{search("%5Edev"): {status: http.StatusBadRequest, body: `{"message": "bad"}`}, search("%5Emain"): {body: `[]`}}),
			want:     want{requests: []string{search("%5Edev"), search("%5Emain")}, reason: "call failed (400)"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, got := server(t, tt.routes)
			branches, err := testReader(t, srv, &bytes.Buffer{}).branches(t.Context(), tt.patterns)
			result := want{branches: branches, requests: got.get()[2:]}
			if err != nil {
				result.reason = reason(err)
			}
			assert.ElementsMatch(t, tt.want.requests, result.requests)
			tt.want.requests, result.requests = nil, nil
			assert.Equal(t, tt.want, result)
		})
	}
}

func TestSearches(t *testing.T) {
	t.Parallel()
	type want struct {
		prefixes []string
	}
	tests := []struct {
		name     string
		patterns []string
		want     want
	}{
		{name: "none", want: want{}},
		{name: "names and wildcards, up to the first", patterns: []string{"main", "release/*", "v{1,2}"}, want: want{prefixes: []string{"main", "release/", "v"}}},
		{name: "a prefix another covers", patterns: []string{"release/v1/*", "release/*", "release/*"}, want: want{prefixes: []string{"release/"}}},
		{name: "a leading wildcard: everything", patterns: []string{"main", "*-prod"}, want: want{prefixes: []string{""}}},
		{name: "GitLab's anchors end the prefix, an empty name adds none", patterns: []string{"deploy$x/*", "", "^a"}, want: want{prefixes: []string{""}}},
		{name: "an anchor inside a name", patterns: []string{"deploy$x"}, want: want{prefixes: []string{"deploy"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{prefixes: searches(tt.patterns)})
		})
	}
}

func pages(path string, n int, item func(page, i int) string) map[string]route {
	routes := projectRoutes()
	for page := 1; page <= n; page++ {
		items := make([]string, perPage)
		for i := range items {
			items[i] = item(page, i)
		}
		key := strings.Replace(path, "page=1&", fmt.Sprintf("page=%d&", page), 1)
		header := map[string]string{}
		if page < n {
			header["X-Next-Page"] = strconv.Itoa(page + 1)
		}
		routes[key] = route{body: "[" + strings.Join(items, ",") + "]", header: header}
	}
	return routes
}

func TestReaderProtectedTags(t *testing.T) {
	t.Parallel()
	type want struct {
		rules  int
		reason string
	}
	tests := []struct {
		name   string
		routes map[string]route
		want   want
	}{
		{
			name:   "each rule, its wildcard read as a glob, a user's level left out",
			routes: withRoutes(map[string]route{protectedTagsPath: {body: `[{"name": "v*", "create_access_levels": [{"access_level": 40}, {"access_level": 30, "group_id": 3}]}]`}}),
			want:   want{rules: 1},
		},
		{
			name:   "one rule, a user's level left out",
			routes: withRoutes(map[string]route{protectedTagsPath: {body: `[{"name": "*", "create_access_levels": [{"access_level": 40, "user_id": 1}, null]}]`}}),
			want:   want{rules: 1},
		},
		{
			name: "1000 rules or more: the protection isn't known",
			routes: pages(protectedTagsPath, 10, func(page, i int) string {
				return fmt.Sprintf(`{"name": "t%d-%d"}`, page, i)
			}),
			want: want{reason: "the project has 1000 protected tags or more"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, _ := server(t, tt.routes)
			rules, err := testReader(t, srv, &bytes.Buffer{}).protectedTags(t.Context())
			got := want{rules: len(rules)}
			if err != nil {
				got.reason = reason(err)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestReaderTags(t *testing.T) {
	t.Parallel()
	page := func(n int) string {
		return strings.Replace(tagsPath, "per_page=100", fmt.Sprintf("per_page=%d", n), 1)
	}
	type want struct {
		tags     int
		requests int
		log      string
		reason   string
	}
	tests := []struct {
		name     string
		patterns []string
		routes   map[string]route
		want     want
	}{
		{name: "every tag", patterns: []string{"v*"}, routes: withRoutes(map[string]route{tagsPath: {body: `[{"name": "v1"}]`}}), want: want{tags: 1, requests: 1}},
		{
			name:     "the 1000 most recent, and no request for the rest",
			patterns: []string{"v*"},
			routes:   pages(tagsPath, 11, func(page, i int) string { return fmt.Sprintf(`{"name": "t%d-%d"}`, page, i) }),
			want:     want{tags: 1000, requests: 10, log: "only the 1000 most recent tags are checked"},
		},
		{
			name:   "no pattern: one tag says whether the project has any",
			routes: withRoutes(map[string]route{page(1): {body: `[{"name": "v1"}]`, header: map[string]string{"X-Next-Page": "2"}}}),
			want:   want{tags: 1, requests: 1},
		},
		{name: "refused", patterns: []string{"v*"}, routes: withRoutes(map[string]route{tagsPath: refused}), want: want{requests: 1, reason: "missing right"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, got := server(t, tt.routes)
			var logs bytes.Buffer
			r := testReader(t, srv, &logs)
			r.log = r.log.Level(-1)
			tags, err := r.tags(t.Context(), tt.patterns)
			result := want{tags: len(tags), requests: len(got.get()) - 2}
			if err != nil {
				result.reason = reason(err)
			}
			if tt.want.log != "" {
				assert.Contains(t, logs.String(), tt.want.log)
			}
			result.log = tt.want.log
			assert.Equal(t, tt.want, result)
		})
	}
}

func TestCollectAtMost(t *testing.T) {
	t.Parallel()
	type want struct {
		items   []int
		reached bool
		err     string
	}
	list := func(items []int, err error) func(gitlab.PaginationOptionFunc) ([]int, *gitlab.Response, error) {
		return func(gitlab.PaginationOptionFunc) ([]int, *gitlab.Response, error) {
			return items, &gitlab.Response{}, err
		}
	}
	tests := []struct {
		name  string
		items []int
		err   error
		n     int
		want  want
	}{
		{name: "fewer", items: []int{1, 2}, n: 3, want: want{items: []int{1, 2}}},
		{name: "as many as asked: reached", items: []int{1, 2, 3}, n: 2, want: want{items: []int{1, 2}, reached: true}},
		{name: "an error", err: errors.New("boom"), n: 2, want: want{err: "boom"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			items, reached, err := collectAtMost(list(tt.items, tt.err), tt.n)
			got := want{items: items, reached: reached}
			if err != nil {
				got.err = err.Error()
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestWildcardGlob(t *testing.T) {
	t.Parallel()
	type want struct {
		glob string
	}
	tests := []struct {
		name     string
		wildcard string
		want     want
	}{
		{name: "a name", wildcard: "main", want: want{glob: "main"}},
		{name: "a wildcard crosses slashes", wildcard: "release/*", want: want{glob: "release/**"}},
		{name: "glob syntax GitLab reads as text", wildcard: `v[1]{a}?\`, want: want{glob: `v\[1\]\{a\}\?\\`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{glob: wildcardGlob(tt.wildcard)})
		})
	}
}
