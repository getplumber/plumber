package lockfile

import (
	"testing"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/misetest"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
	configmise "github.com/getplumber/plumber/v1/internal/config/mise"
)

func TestFormat(t *testing.T) {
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
			want: `{"configs": [], "lockfile_formats": {}, "config": {"exempt_packages": ["jq"], "exempt_paths": ["a/**"], "minimum_version": 5}}`,
		},
		{
			name: "the format of each lockfile",
			doc:  document.Document{Configs: []*document.Config{misetest.Unread("a/mise.toml"), misetest.Config("mise.toml", node, model.Tool{Name: "jq", Version: "1", Plumber: model.ToolFacts{Unquoted: true, Line: 3}})}, Lockfiles: map[string]*model.Lockfile{"mise.lock": lock}},
			want: `{"configs": [{"path": "mise.toml", "local": false, "settings": [], "project": "", "environment": "", "locked_mode": false, "lockfile": {"path": "mise.lock", "known": true}}], "lockfile_formats": {"mise.lock": {"version": 5, "line": 1}}, "config": {"exempt_packages": ["jq"], "exempt_paths": ["a/**"], "minimum_version": 5}}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			misetest.Input(t, Format(configmise.Format{MinimumVersion: 5}, policyinput.Exemptions{Packages: []string{"jq"}, Paths: []string{"a/**"}}), &tt.doc, tt.want)
		})
	}
}
