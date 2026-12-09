package mise

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/pkg/config/control"
)

// TestMise checks the JSON of Mise: a nil list and a zero check are left out.
func TestMise(t *testing.T) {
	t.Parallel()
	type want struct {
		json string
	}
	tests := []struct {
		name string
		mise Mise
		want want
	}{
		{name: "zero", want: want{json: `{"enabled": false, "required": false}`}},
		{
			name: "checks and empty lists",
			mise: Mise{Toggle: control.Toggle{Enabled: true}, Tasks: Tasks{Toggle: control.Toggle{Enabled: true}}, ExemptPaths: []string{}},
			want: want{json: `{"enabled": true, "required": false, "tasks": {"enabled": true}, "exempt_paths": []}`},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := json.Marshal(tt.mise)
			require.NoError(t, err)
			assert.JSONEq(t, tt.want.json, string(got))
		})
	}
}

// TestDefault checks that the block is off and that each call returns new
// values.
func TestDefault(t *testing.T) {
	t.Parallel()
	got := Default()
	assert.False(t, got.Enabled, "the mise block is off by default")
	assert.True(t, got.Lockfile.Enabled)
	assert.True(t, got.Versions.Enabled)
	assert.False(t, got.Sources.Enabled)
	assert.False(t, got.Tasks.Enabled)
	got.Versions.ForbiddenVersions[0] = "changed"
	assert.Equal(t, "latest", Default().Versions.ForbiddenVersions[0])
}

// jsonOf returns v's JSON.
func jsonOf(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	require.NoError(t, err)
	return string(data)
}
