package lockfile

import (
	"testing"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/misetest"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

func TestCommitted(t *testing.T) {
	t.Parallel()
	node := model.Tool{Name: "node", Version: "24", OS: []string{"darwin", "linux/amd64"}, Plumber: model.ToolFacts{Line: 2}}
	lock := &model.Lockfile{LockfileVersion: 5, Plumber: model.LockfileFacts{LockfileVersionLine: 1}, Tools: map[string][]model.LockfileTool{"node": {{Version: "24.1.0", Specifiers: []string{"24"}, Plumber: model.LockfileToolFacts{Line: 3}}}}}
	tests := []struct {
		name string
		doc  document.Document
		want string
	}{
		{
			name: "nothing",
			want: `{"configs": [], "lockfile_paths": [], "config": {"exempt_packages": ["jq"], "exempt_paths": ["a/**"]}}`,
		},
		{
			name: "the tools of each config that was read",
			doc:  document.Document{Configs: []*document.Config{misetest.Unread("a/mise.toml"), misetest.Config("mise.toml", node, model.Tool{Name: "jq", Version: "1", Plumber: model.ToolFacts{Unquoted: true, Line: 3}})}, Lockfiles: map[string]*model.Lockfile{"mise.lock": lock}},
			want: `{"configs": [{"path": "mise.toml", "local": false, "settings": [], "project": "", "environment": "", "locked_mode": false, "lockfile": {"path": "mise.lock", "known": true}, "tools": [{"name": "node", "request": "24", "unquoted": false, "line": 2, "platforms": ["macos", "linux-x64"]}, {"name": "jq", "request": "1", "unquoted": true, "line": 3, "platforms": []}]}], "lockfile_paths": ["mise.lock"], "config": {"exempt_packages": ["jq"], "exempt_paths": ["a/**"]}}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			misetest.Input(t, Committed(setting.Toggle{}, policyinput.Exemptions{Packages: []string{"jq"}, Paths: []string{"a/**"}}), &tt.doc, tt.want)
		})
	}
}
