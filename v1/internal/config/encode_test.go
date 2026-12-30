package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEncodeYAML(t *testing.T) {
	t.Parallel()
	type want struct {
		yaml string
	}
	tests := []struct {
		name     string
		settings map[string]any
		want     want
	}{
		{name: "nothing set", want: want{yaml: "{}\n"}},
		{
			name: "keys in the order of the types",
			settings: map[string]any{
				"mise":         map[string]any{"exempt_paths": []any{}, "enabled": true},
				"capabilities": []any{map[string]any{"recognizers": []any{map[string]any{"commands": []any{"helm *"}, "tool": "helm"}}, "name": "deploy"}},
				"version":      Version,
				"analyze":      map[string]any{"min_score": nil},
			},
			want: want{yaml: `version: "3.0"
analyze:
  min_score: null
mise:
  enabled: true
  exempt_paths: []
capabilities:
  - name: deploy
    recognizers:
      - tool: helm
        commands:
          - helm *
`},
		},
		{name: "a value of another shape is written as it is", settings: map[string]any{"mise": 5}, want: want{yaml: "mise: 5\n"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := EncodeYAML(tt.settings)
			require.NoError(t, err)
			assert.Equal(t, tt.want.yaml, string(got))
		})
	}
}
