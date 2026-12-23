package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPermissions(t *testing.T) {
	t.Parallel()
	type want struct {
		permissions *Permissions
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "none", yaml: "on: push\n"},
		{name: "a shorthand", yaml: "on: push\npermissions: write-all\n", want: want{permissions: &Permissions{Value: "write-all", Line: 2}}},
		{
			name: "scopes",
			yaml: "permissions:\n  contents: read\n",
			want: want{permissions: &Permissions{Value: map[string]string{"contents": "read"}, Line: 1}},
		},
		{name: "no scope", yaml: "permissions: {}\n", want: want{permissions: &Permissions{Value: map[string]string{}, Line: 1}}},
		{name: "empty", yaml: "permissions:\n", want: want{permissions: &Permissions{Line: 1}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.permissions, permissions(node(t, tt.yaml)))
		})
	}
}

func TestPermissionsValue(t *testing.T) {
	t.Parallel()
	type want struct {
		value any
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "string", yaml: "read-all\n", want: want{value: "read-all"}},
		{name: "mapping", yaml: "a: b\n", want: want{value: map[string]string{"a": "b"}}},
		{name: "null", yaml: "~\n"},
		{name: "sequence", yaml: "[a]\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.value, permissionsValue(node(t, tt.yaml)))
		})
	}
}
