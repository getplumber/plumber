package terminal

import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"

	"github.com/muesli/termenv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUseColor(t *testing.T) {
	t.Parallel()
	file, err := os.CreateTemp(t.TempDir(), "out")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, file.Close()) })
	type want struct {
		color bool
	}
	tests := []struct {
		name string
		w    io.Writer
		want want
	}{
		{name: "a buffer", w: &bytes.Buffer{}},
		{name: "a regular file", w: file},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{color: UseColor(false, tt.w)})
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
		name    string
		noColor bool
		env     map[string]string
		w       io.Writer
		want    termenv.Profile
	}{
		{name: "a pipe", w: write, want: termenv.Ascii},
		{name: "the logs of GitHub", env: map[string]string{"GITHUB_ACTIONS": "true"}, w: write, want: termenv.ANSI256},
		{name: "the logs of GitLab", env: map[string]string{"GITLAB_CI": "true"}, w: write, want: termenv.ANSI256},
		{name: "a file in CI", env: map[string]string{"GITLAB_CI": "true"}, w: file, want: termenv.Ascii},
		{name: "--no-color in CI", noColor: true, env: map[string]string{"GITLAB_CI": "true"}, w: write, want: termenv.Ascii},
		{name: "NO_COLOR in CI", env: map[string]string{"GITLAB_CI": "true", "NO_COLOR": "1"}, w: write, want: termenv.Ascii},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, ColorProfile(tt.noColor, tt.w, func(name string) string { return tt.env[name] }))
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
