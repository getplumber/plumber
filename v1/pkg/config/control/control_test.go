package control

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func issueCodes(issues []Issue) []string {
	var codes []string
	for _, issue := range issues {
		codes = append(codes, issue.Code)
	}
	return codes
}

func TestToggleEmbedded(t *testing.T) {
	t.Parallel()
	type config struct {
		Toggle

		Tags []string `json:"tags"`
	}
	type want struct {
		json string
	}
	tests := []struct {
		name   string
		config config
		want   want
	}{
		{name: "on", config: config{Toggle: Toggle{Enabled: true}, Tags: []string{"latest"}}, want: want{json: `{"enabled": true, "tags": ["latest"]}`}},
		{name: "zero", want: want{json: `{"enabled": false, "tags": null}`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := json.Marshal(tt.config)
			require.NoError(t, err)
			assert.JSONEq(t, tt.want.json, string(got))
		})
	}
}

func TestToggleIsEnabled(t *testing.T) {
	t.Parallel()
	assert.True(t, Toggle{Enabled: true}.IsEnabled())
	assert.False(t, Toggle{}.IsEnabled())
}
