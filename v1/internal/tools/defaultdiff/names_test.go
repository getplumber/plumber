package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/pkg/config"
)

// TestControlPaths checks that each v1 path of the table is a control of
// its provider's section in pkg/config, and that no two v0 keys share one.
func TestControlPaths(t *testing.T) {
	t.Parallel()
	data, err := json.Marshal(config.Default())
	require.NoError(t, err)
	var sections struct {
		Github map[string]map[string]json.RawMessage `json:"github"`
		Gitlab map[string]map[string]json.RawMessage `json:"gitlab"`
	}
	require.NoError(t, json.Unmarshal(data, &sections))
	doc := map[string]map[string]map[string]json.RawMessage{"github": sections.Github, "gitlab": sections.Gitlab}
	for provider, names := range controlPaths {
		seen := map[string]string{}
		for v0, path := range names {
			topic, name, ok := strings.Cut(path, ".")
			require.True(t, ok, "%s: %s is not <topic>.<name>", v0, path)
			assert.Contains(t, doc[provider][topic], name, "%s.%s is not a control of pkg/config", provider, path)
			if other, ok := seen[path]; ok {
				t.Errorf("%s and %s both map to %s.%s", v0, other, provider, path)
			}
			seen[path] = v0
		}
	}
}
