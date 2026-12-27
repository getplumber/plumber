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
			doc:  document.Document{Configs: []*model.Config{{Path: "a/mise.toml"}, {Path: "mise.toml"}}},
			want: `{"configs": ["a/mise.toml", "mise.toml"], "config": {"exempt_paths": ["examples/**"]}}`,
		},
		{
			name: "what couldn't be read is there, once",
			doc:  document.Document{Configs: []*model.Config{{Path: "mise.toml"}}, Unread: []document.UnreadFile{{Path: "mise.toml"}, {Path: ".mise"}}},
			want: `{"configs": [".mise", "mise.toml"], "config": {"exempt_paths": []}}`,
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
