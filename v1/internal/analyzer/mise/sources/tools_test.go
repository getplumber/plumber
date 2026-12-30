package sources

import (
	"testing"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/misetest"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
	configmise "github.com/getplumber/plumber/v1/internal/config/mise"
)

func TestTools(t *testing.T) {
	t.Parallel()
	exempt := policyinput.Exemptions{Packages: []string{"jq"}, Paths: []string{"a/**"}}
	tests := []struct {
		name string
		doc  document.Document
		want string
	}{
		{name: "nothing", want: `"unread": [], "running": []`},
		{
			name: "the unread files, and the checks that run",
			doc:  document.Document{Unread: []document.UnreadFile{{Path: "a/mise.toml"}}, Running: []string{"lockfile.committed"}},
			want: `"unread": ["a/mise.toml"], "running": ["lockfile.committed"]`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			misetest.Input(t, Tools(configmise.Trust{Trusted: []string{"t"}}, exempt), &tt.doc, `{"configs": [], "lockfile_sources": {}, `+tt.want+`, "config": {
				"exempt_packages": ["jq"], "exempt_paths": ["a/**"], "trusted_tools": ["t"]
			}}`)
		})
	}
}
