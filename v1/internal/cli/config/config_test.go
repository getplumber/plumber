package config

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewCmd(t *testing.T) {
	t.Parallel()
	type want struct {
		stdout string
		error  string
	}
	tests := []struct {
		name string
		args []string
		want want
	}{
		{name: "no subcommand prints the help", args: nil, want: want{stdout: "validate"}},
		{name: "validate reads the named file", args: []string{"validate", "-c", "missing.yaml"}, want: want{error: "missing.yaml"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cmd := NewCmd()
			cmd.SilenceUsage = true
			cmd.SilenceErrors = true
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&bytes.Buffer{})
			cmd.SetArgs(tt.args)
			err := cmd.Execute()
			if tt.want.error != "" {
				assert.ErrorContains(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Contains(t, out.String(), tt.want.stdout)
		})
	}
}
