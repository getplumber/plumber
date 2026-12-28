package mise

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
	configmise "github.com/getplumber/plumber/v1/pkg/config/mise"
)

func read(path string, tools ...model.Tool) *document.Config {
	location, _ := model.Locate(path)
	return &document.Config{Config: &model.Config{Plumber: model.ConfigFacts{Path: path}, Tools: tools}, Location: location, Lockfile: document.Lockfile{Path: location.LockfileName(), Known: true}}
}

func TestRequired(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		cfg  configmise.Mise
		doc  document.Document
		want string
	}{
		{name: "nothing", want: `{"configs": [], "config": {"exempt_paths": []}}`},
		{
			name: "the path of each config, and the exempted paths",
			cfg:  configmise.Mise{Required: true, ExemptPaths: []string{"examples/**"}},
			doc:  document.Document{Configs: []*document.Config{read("a/mise.toml"), read("mise.toml")}},
			want: `{"configs": ["a/mise.toml", "mise.toml"], "config": {"exempt_paths": ["examples/**"]}}`,
		},
		{
			name: "a folder that couldn't be read, but no other file",
			doc:  document.Document{Configs: []*document.Config{read("mise.toml")}, UnreadFolders: []string{".mise"}, Unread: []document.UnreadFile{{Path: ".mise"}, {Path: ".tool-versions"}}},
			want: `{"configs": ["mise.toml", ".mise"], "config": {"exempt_paths": []}}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			input, err := Required(&tt.cfg).Input(&tt.doc)
			require.NoError(t, err)
			got, err := json.Marshal(input)
			require.NoError(t, err)
			assert.JSONEq(t, tt.want, string(got))
		})
	}
}
