package cli

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/cli/version"
	"github.com/getplumber/plumber/v1/internal/exitcode"
)

func equalError(s string) assert.ErrorAssertionFunc {
	return func(t assert.TestingT, err error, msgAndArgs ...any) bool {
		return assert.EqualError(t, err, s, msgAndArgs...)
	}
}

func testInfo() version.BuildInfo {
	return version.BuildInfo{GoVersion: "go1.0", Version: "1.2.3", Commit: "abc", Date: "today"}
}

func newTestRootCommand(args []string) (c *rootCommand, stdout, stderr *bytes.Buffer) {
	stdout, stderr = &bytes.Buffer{}, &bytes.Buffer{}
	c = newRootCommand(testInfo())
	c.cmd.SetOut(stdout)
	c.cmd.SetErr(stderr)
	c.cmd.SetArgs(append([]string{}, args...))
	return c, stdout, stderr
}

//nolint:paralleltest // it replaces os.Args, which every test of the process shares
func TestExecute(t *testing.T) {
	type want struct {
		error assert.ErrorAssertionFunc
	}
	tests := []struct {
		name string
		args []string
		want want
	}{
		{name: "version --short", args: []string{"plumber", "version", "--short"}, want: want{error: assert.NoError}},
		{name: "unknown command", args: []string{"plumber", "bogus"}, want: want{error: assert.Error}},
		{name: "--log-level before the command", args: []string{"plumber", "--log-level", "debug", "version", "--short"}, want: want{error: assert.NoError}},
		{name: "--log-level after the command", args: []string{"plumber", "version", "--short", "--log-level", "warn"}, want: want{error: assert.NoError}},
		{
			name: "unknown --log-level",
			args: []string{"plumber", "version", "--short", "--log-level", "bogus"},
			want: want{error: equalError(`--log-level: "bogus" is not a log level (want debug, info, warn or error)`)},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := os.Args
			t.Cleanup(func() { os.Args = args })
			os.Args = tt.args
			tt.want.error(t, Execute(testInfo()))
		})
	}
}

func TestNewRootCommand(t *testing.T) {
	t.Parallel()
	type want struct {
		value string
	}
	tests := []struct {
		name  string
		flag  string
		value string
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

func undocumented(cmd *cobra.Command) []string {
	var names []string
	if cmd.Short == "" {
		names = append(names, cmd.CommandPath())
	}
	cmd.LocalFlags().VisitAll(func(f *pflag.Flag) {
		if f.Usage == "" {
			names = append(names, cmd.CommandPath()+" --"+f.Name)
		}
	})
	for _, sub := range cmd.Commands() {
		names = append(names, undocumented(sub)...)
	}
	return names
}

func TestDescriptions(t *testing.T) {
	t.Parallel()
	type want struct {
		undocumented []string
	}
	bare := &cobra.Command{Use: "bare"}
	bare.Flags().Bool("quiet", false, "")
	parent := &cobra.Command{Use: "parent", Short: "A parent"}
	parent.AddCommand(bare)
	tests := []struct {
		name string
		cmd  *cobra.Command
		want want
	}{
		{name: "plumber", cmd: newRootCommand(testInfo()).cmd, want: want{undocumented: nil}},
		{name: "a command and a flag without one", cmd: parent, want: want{undocumented: []string{"parent bare", "parent bare --quiet"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.undocumented, undocumented(tt.cmd))
		})
	}
}

func TestRootCommandExecute(t *testing.T) {
	t.Parallel()
	errFailed := errors.New("failed")
	type want struct {
		error  assert.ErrorAssertionFunc
		stdout string
		stderr string
	}
	tests := []struct {
		name string
		args []string
		err  error
		want want
	}{
		{
			name: "version",
			args: []string{"version"},
			want: want{error: assert.NoError, stdout: "plumber has version 1.2.3 built with go1.0 from abc on today\n"},
		},
		{
			name: "--no-color on any command",
			args: []string{"version", "--no-color"},
			want: want{error: assert.NoError, stdout: "plumber has version 1.2.3 built with go1.0 from abc on today\n"},
		},
		{name: "no --version flag", args: []string{"--version"}, want: want{error: equalError("unknown flag: --version"), stderr: "ERR unknown flag: --version\n"}},
		{name: "no -v shorthand", args: []string{"-v"}, want: want{error: equalError("unknown shorthand flag: 'v' in -v"), stderr: "ERR unknown shorthand flag: 'v' in -v\n"}},
		{name: "no argument prints the help", args: nil, want: want{error: assert.NoError, stdout: "Plumber scans"}},
		{name: "unknown command", args: []string{"bogus"}, want: want{error: equalError(`unknown command "bogus" for "plumber"`), stderr: "ERR unknown command \"bogus\" for \"plumber\"\n"}},
		{
			name: "-c reaches a subcommand",
			args: []string{"config", "validate", "-c", "missing.yaml"},
			want: want{error: func(t assert.TestingT, err error, msgAndArgs ...any) bool {
				return assert.ErrorContains(t, err, "open missing.yaml", msgAndArgs...)
			}, stderr: "ERR read the configuration: open missing.yaml: no such file or directory\n"},
		},
		{
			name: "a command's error comes back as it is",
			args: []string{"failed"},
			err:  errFailed,
			want: want{error: func(t assert.TestingT, err error, msgAndArgs ...any) bool {
				return assert.ErrorIs(t, err, errFailed, msgAndArgs...)
			}, stderr: "ERR failed\n"},
		},
		{
			name: "an error that a command has reported isn't printed again",
			args: []string{"degraded"},
			err:  &exitcode.Error{Code: exitcode.Degraded},
			want: want{error: assert.Error},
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
			assert.Equal(t, tt.want.stderr, stderr.String())
		})
	}
}
