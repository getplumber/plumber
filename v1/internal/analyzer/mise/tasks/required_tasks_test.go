package tasks

import (
	"testing"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/misetest"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
	configmise "github.com/getplumber/plumber/v1/internal/config/mise"
)

func TestRequiredTasks(t *testing.T) {
	t.Parallel()
	root := misetest.Config("mise.toml")
	root.Tasks = []model.Task{{Name: "lint", Alias: []string{"l"}}}
	root.Settings.Task.Skip = []string{"fmt"}
	tests := []struct {
		name string
		doc  document.Document
		want string
	}{
		{name: "nothing", want: `{"projects": [], "folders": {}, "includes": {}, "config": {"required": ["lint"], "exempt_packages": ["jq"], "exempt_paths": ["x/**"]}}`},
		{
			name: "projects, their parents with a config, and shared includes",
			doc: document.Document{
				Projects: []*document.Project{
					{Configs: []*document.Config{root}, Includes: []document.Include{{Name: "./t", Glob: "t"}, {Name: "git::x", Unread: true}}, Excludes: []string{"e"}, ExcludesUnread: true, DisablePaths: []string{"d"}},
					{Folder: "a/b", ExcludesFrom: "x", IncludesFrom: "y", Configs: []*document.Config{misetest.Config("a/b/mise.toml")}},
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
				"config": {"required": ["lint"], "exempt_packages": ["jq"], "exempt_paths": ["x/**"]}
			}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := RequiredTasks(configmise.RequiredTasks{Required: []string{"lint"}}, policyinput.Exemptions{Packages: []string{"jq"}, Paths: []string{"x/**"}})
			misetest.Input(t, c, &tt.doc, tt.want)
		})
	}
}
