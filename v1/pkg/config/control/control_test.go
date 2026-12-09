package control

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestToggleOn(t *testing.T) {
	t.Parallel()
	type want struct {
		on bool
	}
	tests := []struct {
		name   string
		toggle Toggle
		want   want
	}{
		{name: "on", toggle: Toggle{Enabled: true}, want: want{on: true}},
		{name: "off", want: want{on: false}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.on, tt.toggle.On())
		})
	}
}

// TestToggleEmbedded checks that a configuration embedding Toggle has its
// enabled key next to its own keys.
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
