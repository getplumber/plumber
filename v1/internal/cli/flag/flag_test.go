package flag

import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"

	"github.com/muesli/termenv"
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

func TestColorProfile(t *testing.T) {
	t.Parallel()
	read, write, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, errors.Join(read.Close(), write.Close())) })
	file, err := os.CreateTemp(t.TempDir(), "out")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, file.Close()) })
	tests := []struct {
		name string
		args []string
		env  map[string]string
		w    io.Writer
		want termenv.Profile
	}{
		{name: "a pipe", w: write, want: termenv.Ascii},
		{name: "the logs of GitHub", env: map[string]string{"GITHUB_ACTIONS": "true"}, w: write, want: termenv.ANSI256},
		{name: "the logs of GitLab", env: map[string]string{"GITLAB_CI": "true"}, w: write, want: termenv.ANSI256},
		{name: "a file in CI", env: map[string]string{"GITLAB_CI": "true"}, w: file, want: termenv.Ascii},
		{name: "--no-color in CI", args: []string{"--no-color"}, env: map[string]string{"GITLAB_CI": "true"}, w: write, want: termenv.Ascii},
		{name: "NO_COLOR in CI", env: map[string]string{"GITLAB_CI": "true", "NO_COLOR": "1"}, w: write, want: termenv.Ascii},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cmd := &cobra.Command{Use: "test"}
			AddNoColor(cmd.Flags())
			require.NoError(t, cmd.ParseFlags(tt.args))
			assert.Equal(t, tt.want, ColorProfile(cmd, tt.w, func(name string) string { return tt.env[name] }))
		})
	}
}

func TestTerminalProfile(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		env  map[string]string
		want termenv.Profile
	}{
		{name: "every color", env: map[string]string{"COLORTERM": "truecolor", "TERM": "xterm-256color"}, want: termenv.TrueColor},
		{name: "256 colors", env: map[string]string{"TERM": "xterm-256color"}, want: termenv.ANSI256},
		{name: "16 colors", env: map[string]string{"TERM": "xterm"}, want: termenv.ANSI},
		{name: "a terminal without colors", env: map[string]string{"TERM": "dumb"}, want: termenv.Ascii},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, terminalProfile(func(name string) string { return tt.env[name] }))
		})
	}
}
