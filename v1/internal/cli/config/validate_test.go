package config

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func execute(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := NewCmd(viper.New())
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func TestValidate(t *testing.T) {
	t.Parallel()
	valid := writeFile(t, "version: \"3.0\"\n")
	invalid := writeFile(t, "version: \"2.0\"\n")
	type want struct {
		stdout string
		error  string
	}
	tests := []struct {
		name string
		args []string
		want want
	}{
		{name: "valid file", args: []string{"validate", "-c", valid}, want: want{stdout: "Configuration " + valid + " is valid.\n"}},
		{name: "invalid file", args: []string{"validate", "--config", invalid}, want: want{error: "plumber config migrate"}},
		{name: "missing file", args: []string{"validate", "-c", filepath.Join(t.TempDir(), "missing.yaml")}, want: want{error: "missing.yaml"}},
		{name: "argument", args: []string{"validate", "x"}, want: want{error: `unknown command "x"`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			stdout, err := execute(t, tt.args...)
			if tt.want.error != "" {
				assert.ErrorContains(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.stdout, stdout)
		})
	}
}

func TestValidateDefaultFile(t *testing.T) {
	t.Chdir(t.TempDir())
	_, err := execute(t, "validate")
	assert.ErrorContains(t, err, DefaultFile)
}
