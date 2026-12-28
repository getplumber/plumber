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

func TestTasks(t *testing.T) {
	t.Parallel()
	root := read("mise.toml")
	root.Tasks = []model.Task{{Name: "lint", Alias: []string{"l"}}}
	root.Settings.Task.Skip = []string{"fmt"}
	tests := []struct {
		name string
		cfg  configmise.Mise
		doc  document.Document
		want string
	}{
		{name: "nothing", want: `{"projects": [], "folders": {}, "includes": {}, "config": {"required": [], "exempt_paths": []}}`},
		{
			name: "projects, their parents with a config, and shared includes",
			cfg:  configmise.Mise{ExemptPaths: []string{"x/**"}, Tasks: configmise.Tasks{Required: []string{"lint"}}},
			doc: document.Document{
				Projects: []*document.Project{
					{Configs: []*document.Config{root}, Includes: []document.Include{{Name: "./t", Glob: "t"}, {Name: "git::x", Unread: true}}, Excludes: []string{"e"}, ExcludesUnread: true, DisablePaths: []string{"d"}},
					{Folder: "a/b", ExcludesFrom: "x", IncludesFrom: "y", Configs: []*document.Config{read("a/b/mise.toml")}},
					{Folder: "c", Unread: true},
				},
				Tasks: map[string][]document.Task{"t": {{Name: "test", Path: "t/test", Target: "s/test"}}},
			},
			want: `{
				"projects": [{"config": "mise.toml", "folders": [""]}, {"config": "a/b/mise.toml", "folders": ["a/b", ""]}],
				"folders": {
					"": {
						"unread": false, "tasks": [{"name": "lint", "alias": ["l"], "files": ["mise.toml"]}],
						"includes": [{"name": "./t", "glob": "t", "unread": false}, {"name": "git::x", "glob": "", "unread": true}],
						"includes_from": "", "excludes": ["e", "e/**"], "excludes_from": "", "excludes_unread": true, "disable_paths": ["d", "d/**"], "skip": ["fmt"]
					},
					"a/b": {"unread": false, "tasks": [], "includes": [], "includes_from": "y", "excludes": [], "excludes_from": "x", "excludes_unread": false, "disable_paths": [], "skip": []},
					"c": {"unread": true, "tasks": [], "includes": [], "includes_from": "", "excludes": [], "excludes_from": "", "excludes_unread": false, "disable_paths": [], "skip": []}
				},
				"includes": {"t": [{"name": "test", "alias": [], "files": ["t/test", "s/test"]}]},
				"config": {"required": ["lint"], "exempt_paths": ["x/**"]}
			}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			input, err := Tasks(&tt.cfg).Input(&tt.doc)
			require.NoError(t, err)
			got, err := json.Marshal(input)
			require.NoError(t, err)
			assert.JSONEq(t, tt.want, string(got))
		})
	}
}
