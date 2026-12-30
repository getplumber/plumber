package versions

import (
	"testing"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/misetest"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
	configmise "github.com/getplumber/plumber/v1/internal/config/mise"
)

func TestForbiddenVersions(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		doc  document.Document
		want string
	}{
		{
			name: "nothing",
			want: `{"configs": [], "config": {"exempt_packages": ["jq"], "exempt_paths": ["a/**"], "versions": ["latest"]}}`,
		},
		{
			name: "what each config asks for",
			doc:  document.Document{Configs: []*document.Config{misetest.Config("a/mise.toml"), misetest.Config("mise.toml", model.Tool{Name: "node", Prefix: "20", Plumber: model.ToolFacts{Line: 2}})}},
			want: `{"configs": [{"path": "a/mise.toml", "tools": []}, {"path": "mise.toml", "tools": [{"name": "node", "request": "prefix:20", "unquoted": false, "line": 2}]}], "config": {"exempt_packages": ["jq"], "exempt_paths": ["a/**"], "versions": ["latest"]}}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			misetest.Input(t, ForbiddenVersions(configmise.ForbiddenVersions{Versions: []string{"latest"}}, policyinput.Exemptions{Packages: []string{"jq"}, Paths: []string{"a/**"}}), &tt.doc, tt.want)
		})
	}
}
