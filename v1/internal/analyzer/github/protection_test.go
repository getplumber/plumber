package github

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	configrepository "github.com/getplumber/plumber/v1/internal/config/github/repository"
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

type settingsRepository struct {
	defaultBranch string
	branches      []string
	tags          []string
	rulesets      []any
	refused       []string
	missing       []string
}

func ref(prefix, name string) map[string]any {
	return map[string]any{
		"prefix": prefix, "name": name, "refUpdateRule": map[string]any{"allowsForcePushes": true},
		"rules": map[string]any{"nodes": []any{map[string]any{"type": "DELETION", "parameters": nil}}},
	}
}

func (r settingsRepository) named(vars map[string]string, alias, prefix string, names []string) map[string]any {
	fields := map[string]any{"default": nil}
	if prefix == branchPrefix && r.defaultBranch != "" {
		fields["default"] = ref(prefix, r.defaultBranch)
	}
	for name, path := range vars {
		if !strings.HasPrefix(name, alias) {
			continue
		}
		fields[name] = nil
		if short := strings.TrimPrefix(path, prefix); slices.Contains(names, short) {
			fields[name] = ref(prefix, short)
		}
	}
	return fields
}

func (r settingsRepository) page(vars map[string]string, alias string) map[string]any {
	items := r.rulesets
	if dir, ok := vars["prefix_"+alias]; ok {
		kind, names := tagPrefix, r.tags
		if strings.HasPrefix(dir, branchPrefix) {
			kind, names = branchPrefix, r.branches
		}
		items = nil
		for _, name := range names {
			if rest, ok := strings.CutPrefix(kind+name, dir); ok && strings.Contains(rest, vars["start_"+alias]) {
				items = append(items, ref(dir, rest))
			}
		}
	}
	from, _ := strconv.Atoi(vars["after_"+alias]) //nolint:errcheck // the first page has no cursor
	to := min(from+pageSize, len(items))
	return map[string]any{"list": map[string]any{
		"nodes":    append([]any{}, items[from:to]...),
		"pageInfo": map[string]any{"hasNextPage": to < len(items), "endCursor": strconv.Itoa(to)},
	}}
}

func (r settingsRepository) answer(vars map[string]string) (data map[string]any, failures []map[string]any) {
	data = map[string]any{}
	for name := range vars {
		alias, ok := strings.CutPrefix(name, "owner_")
		switch {
		case !ok:
		case slices.Contains(r.refused, alias):
			data[alias] = nil
			failures = append(failures, map[string]any{"type": "FORBIDDEN", "message": "no", "path": []any{alias}})
		case slices.Contains(r.missing, alias):
			data[alias] = map[string]any{"list": nil}
		case alias == branchesSection:
			data[alias] = r.named(vars, "branch", branchPrefix, r.branches)
		case alias == tagsSection:
			data[alias] = r.named(vars, "tag", tagPrefix, r.tags)
		default:
			data[alias] = r.page(vars, alias)
		}
	}
	return data, failures
}

func versions(n int) []string {
	out := make([]string, 0, n)
	for i := range n {
		out = append(out, "v"+strconv.Itoa(10_000+i))
	}
	return out
}

func answered(map[string]string) int { return 0 }

func TestSplit(t *testing.T) {
	t.Parallel()
	type want struct {
		names, searches []string
	}
	tests := []struct {
		name     string
		patterns []string
		want     want
	}{
		{name: "none"},
		{name: "names, and the prefix of each wildcard", patterns: []string{"main", "release/*", ""}, want: want{names: []string{"main"}, searches: []string{"release/"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			names, searches := split(tt.patterns)
			assert.Equal(t, tt.want, want{names: names, searches: searches})
		})
	}
}

func TestSettingsBranches(t *testing.T) {
	t.Parallel()
	type want struct {
		defaultBranch string
		names         []string
		queries       int64
		degraded      int
		error         assert.ErrorAssertionFunc
	}
	tests := []struct {
		name       string
		repository settingsRepository
		patterns   []string
		want       want
	}{
		{
			name:       "names and the default branch in one request, those that don't exist left out",
			repository: settingsRepository{defaultBranch: "trunk", branches: []string{"dev"}},
			patterns:   []string{"dev", "main", ""},
			want:       want{defaultBranch: "trunk", names: []string{"dev", "trunk"}, queries: 1, error: assert.NoError},
		},
		{
			name:       "a wildcard, searched from its prefix",
			repository: settingsRepository{defaultBranch: "main", branches: []string{"release/1", "release/v/2", "other"}},
			patterns:   []string{"release/*"},
			want:       want{defaultBranch: "main", names: []string{"main", "release/1", "release/v/2"}, queries: 2, error: assert.NoError},
		},
		{
			name:       "more than a run reads",
			repository: settingsRepository{defaultBranch: "main", branches: versions(maxRefs + 1)},
			patterns:   []string{"v*"},
			want:       want{defaultBranch: "main", names: append([]string{"main"}, versions(maxRefs)...), queries: 11, degraded: 1, error: assert.NoError},
		},
		{name: "no commit yet", want: want{queries: 1, error: assert.NoError}},
		{name: "refused", repository: settingsRepository{refused: []string{branchesSection}}, want: want{queries: 1, error: assert.Error}},
		{name: "a search refused", repository: settingsRepository{refused: []string{"next"}}, patterns: []string{"v*"}, want: want{queries: 2, error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			client, queries := gitHub(t, "github.com", tt.repository.answer, answered)
			degraded := &analyzer.Degraded{}
			r := newSettings(analyzer.Input{Provider: client, Degraded: degraded}, configrepository.Protection{Branches: configrepository.ProtectedBranches{NamePatterns: tt.patterns}})
			main, branches, err := r.branches(t.Context())
			tt.want.error(t, err)
			var names []string
			for _, b := range branches {
				names = append(names, b.Name)
				assert.Equal(t, &model.RefUpdateRule{AllowsForcePushes: true}, b.RefUpdateRule)
				assert.Equal(t, []model.RepositoryRule{{Type: "DELETION"}}, b.Rules)
			}
			assert.Equal(t, tt.want.defaultBranch, main)
			assert.Equal(t, tt.want.names, names)
			assert.Equal(t, tt.want.queries, queries.Load())
			assert.Len(t, degraded.List(), tt.want.degraded)
			_, err = r.tags(t.Context())
			require.NoError(t, err)
		})
	}
}

func TestSettingsRulesets(t *testing.T) {
	t.Parallel()
	ruleset := map[string]any{
		"enforcement": "ACTIVE", "conditions": map[string]any{"refName": map[string]any{"include": []string{"~ALL"}, "exclude": []string{}}},
		"rules": map[string]any{"nodes": []any{map[string]any{"type": "UPDATE"}}},
	}
	type want struct {
		rulesets []model.Ruleset
		error    assert.ErrorAssertionFunc
	}
	tests := []struct {
		name       string
		repository settingsRepository
		want       want
	}{
		{
			name:       "a ruleset",
			repository: settingsRepository{rulesets: []any{ruleset}},
			want: want{error: assert.NoError, rulesets: []model.Ruleset{{
				Enforcement: "ACTIVE", Conditions: model.RulesetConditions{RefName: &model.NameCondition{Include: []string{"~ALL"}, Exclude: []string{}}},
				Rules: []model.RepositoryRule{{Type: "UPDATE"}},
			}}},
		},
		{name: "none", want: want{rulesets: []model.Ruleset{}, error: assert.NoError}},
		{name: "no answer isn't no ruleset", repository: settingsRepository{missing: []string{rulesetsSection}}, want: want{error: assert.Error}},
		{name: "refused", repository: settingsRepository{refused: []string{rulesetsSection}}, want: want{error: assert.Error}},
		{
			name:       "a page refused",
			repository: settingsRepository{refused: []string{"next"}, rulesets: slices.Repeat([]any{ruleset}, pageSize+1)},
			want:       want{error: assert.Error},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			client, _ := gitHub(t, "github.com", tt.repository.answer, answered)
			rulesets, err := newSettings(analyzer.Input{Provider: client}, configrepository.Protection{}).rulesets(t.Context())
			tt.want.error(t, err)
			assert.Equal(t, tt.want.rulesets, rulesets)
		})
	}
}

func TestSettingsTags(t *testing.T) {
	t.Parallel()
	type want struct {
		tags     []string
		queries  int64
		degraded int
		error    assert.ErrorAssertionFunc
	}
	unrelated := versions(maxRefs + 1)
	for i, name := range unrelated {
		unrelated[i] = "server-" + name
	}
	tests := []struct {
		name       string
		repository settingsRepository
		patterns   []string
		want       want
	}{
		{name: "no pattern: one tag is enough", repository: settingsRepository{tags: []string{"v1"}}, want: want{tags: []string{"v1"}, queries: 1, error: assert.NoError}},
		{
			name:       "names and prefixes in one request",
			repository: settingsRepository{tags: []string{"v1", "rel/v1", "x", "latest"}},
			patterns:   []string{"v*", "rel/*", "latest", "gone"},
			want:       want{tags: []string{"latest", "rel/v1", "v1"}, queries: 1, error: assert.NoError},
		},
		{name: "the most recent ones", repository: settingsRepository{tags: versions(maxRefs + 1)}, patterns: []string{"v*"}, want: want{tags: versions(maxRefs), queries: 10, error: assert.NoError}},
		{name: "too many others to know", repository: settingsRepository{tags: unrelated}, patterns: []string{"v*"}, want: want{queries: 10, degraded: 1, error: assert.NoError}},
		{name: "refused", repository: settingsRepository{refused: []string{tagsSection}}, want: want{queries: 1, error: assert.Error}},
		{name: "a search refused", repository: settingsRepository{refused: []string{"tags0"}}, want: want{queries: 1, error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			client, queries := gitHub(t, "github.com", tt.repository.answer, answered)
			degraded := &analyzer.Degraded{}
			r := newSettings(analyzer.Input{Provider: client, Degraded: degraded}, configrepository.Protection{Tags: setting.ProtectedTags{NamePatterns: tt.patterns}})
			tags, err := r.tags(t.Context())
			tt.want.error(t, err)
			assert.Equal(t, tt.want.tags, tags)
			assert.Equal(t, tt.want.queries, queries.Load())
			assert.Len(t, degraded.List(), tt.want.degraded)
		})
	}
}

func TestSettingsRead(t *testing.T) {
	t.Parallel()
	type want struct {
		error assert.ErrorAssertionFunc
	}
	tests := []struct {
		name     string
		provider analyzer.Input
		want     want
	}{
		{name: "a provider with no GitHub session", provider: analyzer.Input{Provider: forge("other")}, want: want{error: errorContains("no GitHub session")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := newSettings(tt.provider, configrepository.Protection{})
			require.Nil(t, r.s)
			tt.want.error(t, r.read(t.Context()))
			_, _, err := r.branches(t.Context())
			tt.want.error(t, err)
			_, err = r.rulesets(t.Context())
			tt.want.error(t, err)
			_, err = r.tags(t.Context())
			tt.want.error(t, err)
		})
	}
}
