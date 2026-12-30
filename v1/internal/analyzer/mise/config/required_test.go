package config

import (
	"testing"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/misetest"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

func TestRequired(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		doc  document.Document
		want string
	}{
		{
			name: "nothing",
			want: `{"configs": [], "config": {"exempt_packages": ["jq"], "exempt_paths": ["a/**"]}}`,
		},
		{
			name: "the path of each config",
			doc:  document.Document{Configs: []*document.Config{misetest.Config("a/mise.toml"), misetest.Config("mise.toml")}},
			want: `{"configs": ["a/mise.toml", "mise.toml"], "config": {"exempt_packages": ["jq"], "exempt_paths": ["a/**"]}}`,
		},
		{
			name: "a folder that couldn't be read, but no other file",
			doc:  document.Document{Configs: []*document.Config{misetest.Config("mise.toml")}, UnreadFolders: []string{".mise"}, Unread: []document.UnreadFile{{Path: ".mise"}, {Path: ".tool-versions"}}},
			want: `{"configs": ["mise.toml", ".mise"], "config": {"exempt_packages": ["jq"], "exempt_paths": ["a/**"]}}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			misetest.Input(t, Required(setting.Toggle{}, policyinput.Exemptions{Packages: []string{"jq"}, Paths: []string{"a/**"}}), &tt.doc, tt.want)
		})
	}
}
