package lockfile

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/misetest"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

func TestLockedTools(t *testing.T) {
	t.Parallel()
	node := model.Tool{Name: "node", Version: "24", Plumber: model.ToolFacts{Line: 2}}
	lock := &model.Lockfile{LockfileVersion: 5, Plumber: model.LockfileFacts{LockfileVersionLine: 1}, Tools: map[string][]model.LockfileTool{"node": {{Version: "24.1.0", Specifiers: []string{"24"}, Plumber: model.LockfileToolFacts{Line: 3}}}}}
	tests := []struct {
		name string
		doc  document.Document
		want string
	}{
		{
			name: "nothing",
			want: `{"configs": [], "lockfile_versions": {}, "tool_versions": [], "config": {"exempt_packages": ["jq"], "exempt_paths": ["a/**"]}}`,
		},
		{
			name: "whether each tool is locked",
			doc:  document.Document{Configs: []*document.Config{misetest.Unread("a/mise.toml"), misetest.Config("mise.toml", node, model.Tool{Name: "jq", Version: "1", Plumber: model.ToolFacts{Unquoted: true, Line: 3}})}, Lockfiles: map[string]*model.Lockfile{"mise.lock": lock}},
			want: `{"configs": [{"path": "mise.toml", "local": false, "settings": [], "project": "", "environment": "", "locked_mode": false, "lockfile": {"path": "mise.lock", "known": true}, "tools": [
				{"name": "node", "request": "24", "unquoted": false, "line": 2, "platforms": [], "locked": true}, {"name": "jq", "request": "1", "unquoted": true, "line": 3, "platforms": [], "locked": false}
			]}], "lockfile_versions": {"mise.lock": 5}, "tool_versions": [], "config": {"exempt_packages": ["jq"], "exempt_paths": ["a/**"]}}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			misetest.Input(t, LockedTools(setting.Toggle{}, policyinput.Exemptions{Packages: []string{"jq"}, Paths: []string{"a/**"}}), &tt.doc, tt.want)
		})
	}
}

func TestAsdfFiles(t *testing.T) {
	t.Parallel()
	jq := model.Tool{Name: "jq", Plumber: model.ToolFacts{Line: 1}}
	got := asdfFiles(&document.Document{
		Configs:       []*document.Config{misetest.Config("mise.toml", model.Tool{Name: "node"}), {Config: &model.Config{Plumber: model.ConfigFacts{Path: "a/mise.toml"}}, Location: model.Location{Project: "a"}, Unread: true}},
		UnreadFolders: []string{"b/.mise"},
		ToolVersions: []*model.ToolVersions{
			{Plumber: model.ToolVersionsFacts{Path: ".tool-versions"}, Tools: []model.Tool{{Name: "nodejs", Plumber: model.ToolFacts{Line: 1}}}},
			{Plumber: model.ToolVersionsFacts{Path: "a/.tool-versions"}, Tools: []model.Tool{jq}},
			{Plumber: model.ToolVersionsFacts{Path: "b/.tool-versions"}},
			{Plumber: model.ToolVersionsFacts{Path: "c/.tool-versions"}},
		},
	})
	none := map[string]any{}
	assert.Equal(t, []toolVersions{
		{Path: ".tool-versions", Known: true, Tools: []asdfTool{{Name: "nodejs", Line: 1, Platforms: []string{}, MiseName: "node"}}, Declared: map[string]any{"node": struct{}{}}},
		{Path: "a/.tool-versions", Project: "a", Tools: []asdfTool{{Name: "jq", Line: 1, Platforms: []string{}, MiseName: "jq"}}, Declared: none},
		{Path: "b/.tool-versions", Project: "b", Tools: []asdfTool{}, Declared: none},
		{Path: "c/.tool-versions", Project: "c", Known: true, Tools: []asdfTool{}, Declared: none},
	}, got)
}
