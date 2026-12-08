package cli

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/cli/version"
)

// equalError returns an assertion that the error is s.
func equalError(s string) assert.ErrorAssertionFunc {
	return func(t assert.TestingT, err error, msgAndArgs ...any) bool {
		return assert.EqualError(t, err, s, msgAndArgs...)
	}
}

func testInfo() version.BuildInfo {
	return version.BuildInfo{GoVersion: "go1.0", Version: "1.2.3", Commit: "abc", Date: "today"}
}

// newTestRootCommand returns a root command that writes its output and usage
// to the returned buffers instead of os.Stdout and os.Stderr.
func newTestRootCommand(args []string) (c *rootCommand, stdout, stderr *bytes.Buffer) {
	stdout, stderr = &bytes.Buffer{}, &bytes.Buffer{}
	c = newRootCommand(testInfo())
	c.cmd.SetOut(stdout)
	c.cmd.SetErr(stderr)
	c.cmd.SetArgs(append([]string{}, args...)) // never nil: cobra would read os.Args.
	return c, stdout, stderr
}

// TestExecute runs the command line of the process, so it sets os.Args and
// doesn't run in parallel.
//
//nolint:paralleltest // it replaces os.Args, which every test of the process shares
func TestExecute(t *testing.T) {
	type want struct {
		error assert.ErrorAssertionFunc
	}
	tests := []struct {
		name string
		args []string // os.Args of the process
		want want
	}{
		{name: "version --short", args: []string{"plumber", "version", "--short"}, want: want{error: assert.NoError}},
		{name: "unknown command", args: []string{"plumber", "bogus"}, want: want{error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Cleanup(viper.Reset)
			args := os.Args
			t.Cleanup(func() { os.Args = args })
			os.Args = tt.args
			tt.want.error(t, Execute(testInfo()))
		})
	}
}

// TestSetupEnv writes to the global viper and to the environment, so it
// doesn't run in parallel. Go runs it before it resumes the parallel tests.
func TestSetupEnv(t *testing.T) {
	type want struct {
		value string // read from viper
	}
	tests := []struct {
		name  string
		env   string // environment variable to set
		value string
		key   string // viper key to read
		want  want
	}{
		{name: "key reads PLUMBER_<KEY>", env: "PLUMBER_LOG_LEVEL", value: "debug", key: "log_level", want: want{value: "debug"}},
		{name: "no prefix, not read", env: "LOG_LEVEL", value: "debug", key: "log_level", want: want{value: ""}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Cleanup(viper.Reset)
			setupEnv()
			t.Setenv(tt.env, tt.value)
			assert.Equal(t, tt.want.value, viper.GetString(tt.key))
		})
	}
}

// TestNewRootCommand checks that a root command keeps no state another one
// sees: a flag set on the first keeps its default on the second.
func TestNewRootCommand(t *testing.T) {
	t.Parallel()
	type want struct {
		value string // read on the second command
	}
	tests := []struct {
		name  string
		flag  string
		value string // set on the first command
		want  want
	}{
		{name: "help set on the first stays off on the second", flag: "help", value: "true", want: want{value: "false"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			first := newRootCommand(testInfo())
			first.cmd.InitDefaultHelpFlag()
			require.NoError(t, first.cmd.Flags().Set(tt.flag, tt.value))
			second := newRootCommand(testInfo())
			second.cmd.InitDefaultHelpFlag()
			assert.Equal(t, tt.want.value, second.cmd.Flags().Lookup(tt.flag).Value.String())
		})
	}
}

// TestRootCommandExecute checks that the root prints nothing of its own: the
// commands print their output, and an error comes back for main.
func TestRootCommandExecute(t *testing.T) {
	t.Parallel()
	errFailed := errors.New("failed")
	type want struct {
		error  assert.ErrorAssertionFunc
		stdout string // a prefix of stdout; empty means stdout is empty
	}
	tests := []struct {
		name string
		args []string
		// err, when set, is the error of an extra command named after
		// args[0].
		err  error
		want want
	}{
		{
			name: "version",
			args: []string{"version"},
			want: want{error: assert.NoError, stdout: "plumber has version 1.2.3 built with go1.0 from abc on today\n"},
		},
		{name: "no --version flag", args: []string{"--version"}, want: want{error: equalError("unknown flag: --version")}},
		{name: "no -v shorthand", args: []string{"-v"}, want: want{error: equalError("unknown shorthand flag: 'v' in -v")}},
		{name: "no argument prints the help", args: nil, want: want{error: assert.NoError, stdout: "Plumber scans"}},
		{name: "unknown command", args: []string{"bogus"}, want: want{error: equalError(`unknown command "bogus" for "plumber"`)}},
		{
			name: "a command's error comes back as it is",
			args: []string{"failed"},
			err:  errFailed,
			want: want{error: func(t assert.TestingT, err error, msgAndArgs ...any) bool {
				return assert.ErrorIs(t, err, errFailed, msgAndArgs...)
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, stdout, stderr := newTestRootCommand(tt.args)
			if tt.err != nil {
				c.cmd.AddCommand(&cobra.Command{Use: tt.args[0], RunE: func(*cobra.Command, []string) error {
					return tt.err
				}})
			}
			tt.want.error(t, c.Execute(t.Context()))
			if tt.want.stdout == "" {
				assert.Empty(t, stdout.String())
			} else {
				assert.True(t, strings.HasPrefix(stdout.String(), tt.want.stdout), "stdout %q has no prefix %q", stdout, tt.want.stdout)
			}
			assert.Empty(t, stderr.String(), "the root prints nothing")
		})
	}
}
