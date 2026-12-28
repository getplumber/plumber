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

func TestVersions(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		cfg  configmise.Mise
		doc  document.Document
		want string
	}{
		{name: "nothing", want: `{"configs": [], "config": {"forbidden_versions": [], "exempt_packages": [], "exempt_paths": []}}`},
		{
			name: "what each config asks for",
			cfg:  configmise.Mise{ExemptPackages: []string{"jq"}, ExemptPaths: []string{"a/**"}, Versions: configmise.Versions{ForbiddenVersions: []string{"latest"}}},
			doc: document.Document{Configs: []*document.Config{
				read("a/mise.toml"), read("mise.toml", model.Tool{Name: "node", Prefix: "20", Plumber: model.ToolFacts{Line: 2}}, model.Tool{Name: "go", Version: "1.25", Plumber: model.ToolFacts{Unquoted: true, Line: 3}}),
			}},
			want: `{"configs": [{"path": "a/mise.toml", "tools": []}, {"path": "mise.toml", "tools": [
				{"name": "node", "request": "prefix:20", "unquoted": false, "line": 2}, {"name": "go", "request": "1.25", "unquoted": true, "line": 3}
			]}], "config": {"forbidden_versions": ["latest"], "exempt_packages": ["jq"], "exempt_paths": ["a/**"]}}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			input, err := Versions(&tt.cfg).Input(&tt.doc)
			require.NoError(t, err)
			got, err := json.Marshal(input)
			require.NoError(t, err)
			assert.JSONEq(t, tt.want, string(got))
		})
	}
}
