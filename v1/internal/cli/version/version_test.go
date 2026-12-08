package version

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
)

func testInfo() BuildInfo {
	return BuildInfo{GoVersion: "go1.0", Version: "1.2.3", Commit: "abc", Date: "today"}
}

func TestBuildInfoString(t *testing.T) {
	t.Parallel()
	type want struct {
		text string
	}
	tests := []struct {
		name string
		info BuildInfo
		want want
	}{
		{name: "release build", info: testInfo(), want: want{text: "plumber has version 1.2.3 built with go1.0 from abc on today"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.text, tt.info.String())
		})
	}
}

// execute has no test of its own: it is the command's RunE, which cobra runs
// in TestNewCmd.

// TestNewCmd checks the command line: the flags, the arguments it takes and
// what each option writes.
func TestNewCmd(t *testing.T) {
	t.Parallel()
	type want struct {
		error  assert.ErrorAssertionFunc
		output string // checked when the command succeeds
	}
	tests := []struct {
		name string
		args []string
		want want
	}{
		{
			name: "no flag",
			args: []string{},
			want: want{error: assert.NoError, output: "plumber has version 1.2.3 built with go1.0 from abc on today\n"},
		},
		{
			name: "--json",
			args: []string{"--json"},
			want: want{error: assert.NoError, output: `{"goVersion":"go1.0","version":"1.2.3","commit":"abc","date":"today"}` + "\n"},
		},
		{name: "--short", args: []string{"--short"}, want: want{error: assert.NoError, output: "1.2.3\n"}},
		{
			name: "--json wins over --short",
			args: []string{"--json", "--short"},
			want: want{error: assert.NoError, output: `{"goVersion":"go1.0","version":"1.2.3","commit":"abc","date":"today"}` + "\n"},
		},
		{name: "argument", args: []string{"extra"}, want: want{error: assert.Error}},
		{name: "unknown flag", args: []string{"--bogus"}, want: want{error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			cmd := NewCmd(testInfo())
			cmd.SetOut(&out)
			cmd.SetErr(&bytes.Buffer{}) // cobra's usage on an error
			cmd.SetArgs(tt.args)
			err := cmd.ExecuteContext(t.Context())
			tt.want.error(t, err)
			if err == nil {
				assert.Equal(t, tt.want.output, out.String())
			}
		})
	}
}

func TestPrintVersion(t *testing.T) {
	t.Parallel()
	type want struct {
		error  assert.ErrorAssertionFunc
		output string
	}
	tests := []struct {
		name string
		want want
	}{
		{
			name: "one line and a newline",
			want: want{error: assert.NoError, output: "plumber has version 1.2.3 built with go1.0 from abc on today\n"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			tt.want.error(t, printVersion(&out, testInfo()))
			assert.Equal(t, tt.want.output, out.String())
		})
	}
}
