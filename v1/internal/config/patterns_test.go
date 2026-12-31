package config

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/jsonkey"
)

func setAt(key string, patterns ...string) string {
	keys := strings.Split(key, ".")
	return "{" + strings.Join(keys, ": {") + `: ["` + strings.Join(patterns, `", "`) + `"]` + strings.Repeat("}", len(keys))
}

func TestConfigValidatePatterns(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		yaml string
		want string
	}{
		{name: "the default"},
		{name: "a parenthesis in a glob", yaml: setAt("gitlab.ci.include.forbidden_versions.forbidden_versions", "(")},
		{
			name: "a glob",
			yaml: setAt("gitlab.ci.include.forbidden_versions.forbidden_versions", "main", "[main"),
			want: `gitlab.ci.include.forbidden_versions.forbidden_versions: pattern "[main" isn't a valid glob: `,
		},
		{
			name: "a glob that isn't valid in lower case",
			yaml: setAt("mise.sources.tools.trusted", "[Z-a]"),
			want: `mise.sources.tools.trusted: pattern "[Z-a]" isn't a valid glob: `,
		},
		{
			name: "a regular expression",
			yaml: setAt("gitlab.ci.script.unsafe_variable_expansion.allowed_patterns", "("),
			want: `gitlab.ci.script.unsafe_variable_expansion.allowed_patterns: pattern "(" isn't a valid regular expression: `,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg, err := decodeYAML(t, tt.yaml)
			require.NoError(t, err)
			err = cfg.validatePatterns()
			if tt.want == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, tt.want)
		})
	}
}

func listKeys(t reflect.Type, path string) []string {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch {
	case t == reflect.TypeFor[[]string]():
		return []string{path}
	case t.Kind() != reflect.Struct:
		return nil
	}
	var keys []string
	for key, f := range jsonkey.Fields(t) {
		keys = append(keys, listKeys(f.Type, jsonkey.Join(path, key))...)
	}
	return keys
}

func TestConfigPatternLists(t *testing.T) {
	t.Parallel()
	names := []string{
		"github.workflow.env.debug_trace.forbidden_variables",
		"github.workflow.uses.pinned_by_sha.trusted_owners",
		"gitlab.ci.variables.debug_trace.forbidden_variables",
		"gitlab.ci.variables.overridden_variables.variables",
		"mise.lockfile.platforms.required",
		"mise.lockfile.provenance.trusted",
	}
	checkedByRunners := []string{
		"github.workflow.runners.authorized_runners.applies_to.capabilities",
		"github.workflow.runners.authorized_runners.forbidden_labels",
		"gitlab.ci.runners.authorized_runners.applies_to.capabilities",
		"gitlab.ci.runners.authorized_runners.forbidden_labels",
	}
	got := slices.Concat(names, checkedByRunners)
	for _, list := range Default().patternLists() {
		got = append(got, list.key)
		t.Run(list.key, func(t *testing.T) {
			t.Parallel()
			cfg, err := decodeYAML(t, setAt(list.key, "a["))
			require.NoError(t, err)
			assert.ErrorContains(t, cfg.validatePatterns(), list.key+`: pattern "a[" isn't a valid `)
		})
	}
	assert.ElementsMatch(t, listKeys(reflect.TypeFor[Config](), ""), got, "a list of settings is a list of patterns, or of names")
}
