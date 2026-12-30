package github

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	configrepository "github.com/getplumber/plumber/v1/internal/config/github/repository"
	"github.com/getplumber/plumber/v1/internal/config/setting"
	providergithub "github.com/getplumber/plumber/v1/internal/provider/github"
)

type publicAPI map[string]string

func (p publicAPI) RoundTrip(req *http.Request) (*http.Response, error) {
	address := strings.TrimPrefix(req.URL.Host+req.URL.RequestURI(), "api.github.com/repos/o/r")
	body, ok := p[address]
	status := http.StatusOK
	switch {
	case address == "/commits/HEAD":
		body = `{"sha": "abc"}`
	case !ok:
		status, body = http.StatusNotFound, `{"message": "Not Found"}`
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
}

func (p publicAPI) client(t *testing.T) (*providergithub.Client, *providergithub.Session) {
	t.Helper()
	client, err := providergithub.New(zerolog.Nop(), "github.com", "o/r", "")
	require.NoError(t, err)
	client.Token, client.Transport = "t", p
	s, err := client.Session(t.Context())
	require.NoError(t, err)
	s.Anonymous = true
	return client, s
}

const ownRefs = "github.com/o/r/info/refs?service=git-upload-pack"

func (p publicAPI) settings(t *testing.T, cfg configrepository.Protection) *publicSettings {
	t.Helper()
	client, s := p.client(t)
	return newPublicSettings(t.Context(), s, newSettings(analyzer.Input{Provider: client}, cfg), cfg.Branches)
}

func TestPublicSettingsBranches(t *testing.T) {
	t.Parallel()
	const (
		repository = `{"default_branch": "main"}`
		open       = `{"protection": {"enabled": false}}`
	)
	many := make([]string, 0, maxPublicBranches+1)
	for i := range maxPublicBranches + 1 {
		many = append(many, fmt.Sprintf("a refs/heads/release/%d", i))
	}
	type want struct {
		defaultBranch string
		branches      []model.Branch
		error         assert.ErrorAssertionFunc
	}
	tests := []struct {
		name       string
		api        publicAPI
		anyDefault bool
		want       want
	}{
		{
			name:       "a default branch that no setting asks for isn't read",
			api:        publicAPI{"": repository, ownRefs: refList("a refs/heads/main")},
			anyDefault: true,
			want:       want{error: assert.NoError, defaultBranch: "main", branches: []model.Branch{}},
		},
		{
			name: "the default branch and those of the patterns, with the rules of their rulesets",
			api: publicAPI{
				"": repository, ownRefs: refList("a refs/heads/main", "a refs/heads/stable-other", "a refs/heads/release/1", "a refs/tags/dev"),
				"/branches/main": open, "/rules/branches/main?per_page=100": `[{"type": "pull_request", "parameters": {"require_code_owner_review": true}}, {"type": "non_fast_forward"}]`,
				"/branches/release/1": open, "/rules/branches/release/1?per_page=100": `[]`,
			},
			want: want{error: assert.NoError, defaultBranch: "main", branches: []model.Branch{
				{Name: "main", Rules: []model.RepositoryRule{{Type: "PULL_REQUEST", Parameters: model.RuleParameters{RequireCodeOwnerReview: true}}, {Type: "NON_FAST_FORWARD"}}},
				{Name: "release/1", Rules: []model.RepositoryRule{}},
			}},
		},
		{
			name: "a branch protection rule: its settings aren't public",
			api:  publicAPI{"": repository, ownRefs: refList("a refs/heads/main"), "/branches/main": `{"protection": {"enabled": true}}`},
			want: want{error: assert.Error},
		},
		{name: "too many branches", api: publicAPI{"": repository, ownRefs: refList(many...)}, want: want{error: assert.Error}},
		{name: "rules refused", api: publicAPI{"": repository, ownRefs: refList("a refs/heads/main"), "/branches/main": open}, want: want{error: assert.Error}},
		{name: "branch refused", api: publicAPI{"": repository, ownRefs: refList("a refs/heads/main")}, want: want{error: assert.Error}},
		{name: "refs refused", api: publicAPI{"": repository}, want: want{error: assert.Error}},
		{name: "repository refused", want: want{error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := tt.api.settings(t, configrepository.Protection{Branches: configrepository.ProtectedBranches{NamePatterns: []string{"dev", "release/*", "*-stable"}, DefaultMustBeProtected: !tt.anyDefault}})
			main, branches, err := p.branches(t.Context())
			tt.want.error(t, err)
			if err == nil {
				assert.Equal(t, tt.want.defaultBranch, main)
				assert.Equal(t, tt.want.branches, branches)
			}
		})
	}
}

func TestMatchesAny(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		patterns []string
		branch   string
		want     bool
	}{
		{name: "no pattern", branch: "main"},
		{name: "a wildcard crosses a slash, as in the policy", patterns: []string{"release/*"}, branch: "release/v1/2", want: true},
		{name: "a leading wildcard", patterns: []string{"*-stable"}, branch: "v1-stable", want: true},
		{name: "another name", patterns: []string{"*-stable", "main"}, branch: "dev"},
		{name: "a pattern that isn't valid matches nothing", patterns: []string{"[a"}, branch: "[a"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, matchesAny(tt.patterns)(tt.branch))
		})
	}
}

func TestPublicSettingsRulesets(t *testing.T) {
	t.Parallel()
	const list = "/rulesets?targets=tag&includes_parents=true&per_page=100"
	type want struct {
		rulesets []model.Ruleset
		error    assert.ErrorAssertionFunc
	}
	tests := []struct {
		name string
		api  publicAPI
		want want
	}{
		{
			name: "a ruleset, in the words of GraphQL",
			api: publicAPI{list: `[{"id": 7}]`, "/rulesets/7?includes_parents=true": `{"enforcement": "active",
				"conditions": {"ref_name": {"include": ["~ALL"], "exclude": []}}, "rules": [{"type": "update"}]}`},
			want: want{error: assert.NoError, rulesets: []model.Ruleset{{
				Enforcement: "ACTIVE", Conditions: model.RulesetConditions{RefName: &model.NameCondition{Include: []string{"~ALL"}, Exclude: []string{}}},
				Rules: []model.RepositoryRule{{Type: "UPDATE"}},
			}}},
		},
		{name: "none", api: publicAPI{list: `[]`}, want: want{error: assert.NoError, rulesets: []model.Ruleset{}}},
		{name: "a ruleset refused", api: publicAPI{list: `[{"id": 7}]`}, want: want{error: assert.Error}},
		{name: "list refused", want: want{error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rulesets, err := tt.api.settings(t, configrepository.Protection{}).rulesets(t.Context())
			tt.want.error(t, err)
			if err == nil {
				assert.Equal(t, tt.want.rulesets, rulesets)
			}
		})
	}
}

func TestPublicSettingsTags(t *testing.T) {
	t.Parallel()
	refs := refList("a refs/heads/v9", "a refs/tags/other", "a refs/tags/v1", "b refs/tags/v1^{}", "a refs/tags/v2")
	type want struct {
		tags  []string
		error assert.ErrorAssertionFunc
	}
	tests := []struct {
		name     string
		api      publicAPI
		patterns []string
		want     want
	}{
		{name: "those of the patterns", api: publicAPI{ownRefs: refs}, patterns: []string{"v*", "missing"}, want: want{tags: []string{"v1", "v2"}, error: assert.NoError}},
		{name: "no pattern: one, to know that the repository has tags", api: publicAPI{ownRefs: refs}, want: want{tags: []string{"other"}, error: assert.NoError}},
		{name: "refused", want: want{error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tags, err := tt.api.settings(t, configrepository.Protection{Tags: setting.ProtectedTags{NamePatterns: tt.patterns}}).tags(t.Context())
			tt.want.error(t, err)
			assert.Equal(t, tt.want.tags, tags)
		})
	}
}

func TestProtectionSettings(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		anonymous bool
		want      protectionReader
	}{
		{name: "with a token", want: &settings{}},
		{name: "without one", anonymous: true, want: &publicSettings{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			client, s := publicAPI{}.client(t)
			s.Anonymous = tt.anonymous
			assert.IsType(t, tt.want, protectionSettings(t.Context(), analyzer.Input{Provider: client}, configrepository.Protection{}))
		})
	}
}
