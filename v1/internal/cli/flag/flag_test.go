package flag

import (
	"bytes"
	"io"
	"os"
	"testing"

	"github.com/rs/zerolog"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAddConfig(t *testing.T) {
	t.Parallel()
	type want struct {
		path string
	}
	tests := []struct {
		name string
		args []string
		want want
	}{
		{name: "not given", args: nil, want: want{path: ""}},
		{name: "short", args: []string{"-c", "a.yaml"}, want: want{path: "a.yaml"}},
		{name: "long", args: []string{"--config=b.yaml"}, want: want{path: "b.yaml"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var path string
			fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
			AddConfig(fs, &path)
			require.NoError(t, fs.Parse(tt.args))
			assert.Equal(t, tt.want.path, path)
		})
	}
}

func TestAddNoColor(t *testing.T) {
	t.Parallel()
	type want struct {
		noColor bool
	}
	tests := []struct {
		name string
		args []string
		want want
	}{
		{name: "not given", args: nil, want: want{noColor: false}},
		{name: "given", args: []string{"--no-color"}, want: want{noColor: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
			AddNoColor(fs)
			require.NoError(t, fs.Parse(tt.args))
			got, err := fs.GetBool("no-color")
			require.NoError(t, err)
			assert.Equal(t, tt.want.noColor, got)
		})
	}
}

func TestAddLogLevel(t *testing.T) {
	t.Parallel()
	type want struct {
		value string
	}
	tests := []struct {
		name string
		args []string
		want want
	}{
		{name: "not given", args: nil, want: want{value: "info"}},
		{name: "given", args: []string{"--log-level", "debug"}, want: want{value: "debug"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
			AddLogLevel(fs)
			require.NoError(t, fs.Parse(tt.args))
			assert.Equal(t, tt.want.value, fs.Lookup("log-level").Value.String())
		})
	}
}

func TestLogLevel(t *testing.T) {
	t.Parallel()
	type want struct {
		level zerolog.Level
		error string
	}
	tests := []struct {
		name string
		args []string
		want want
	}{
		{name: "not given", want: want{level: zerolog.InfoLevel}},
		{name: "warn", args: []string{"--log-level", "warn"}, want: want{level: zerolog.WarnLevel}},
		{name: "unknown", args: []string{"--log-level", "bogus"}, want: want{error: `--log-level: "bogus" is not a log level (want debug, info, warn or error)`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cmd := &cobra.Command{Use: "test"}
			AddLogLevel(cmd.Flags())
			require.NoError(t, cmd.ParseFlags(tt.args))
			got, err := LogLevel(cmd)
			if tt.want.error != "" {
				assert.EqualError(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.level, got)
		})
	}
}

func TestUseColor(t *testing.T) {
	t.Parallel()
	file, err := os.CreateTemp(t.TempDir(), "out")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, file.Close()) })
	type want struct {
		color bool
	}
	tests := []struct {
		name    string
		addFlag bool
		args    []string
		w       io.Writer
		want    want
	}{
		{name: "buffer, no flag", w: &bytes.Buffer{}, want: want{color: false}},
		{name: "regular file, flag not given", addFlag: true, w: file, want: want{color: false}},
		{name: "--no-color returns before looking at the writer", addFlag: true, args: []string{"--no-color"}, w: file, want: want{color: false}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cmd := &cobra.Command{Use: "test"}
			if tt.addFlag {
				AddNoColor(cmd.Flags())
			}
			require.NoError(t, cmd.ParseFlags(tt.args))
			assert.Equal(t, tt.want.color, UseColor(cmd, tt.w))
		})
	}
}
