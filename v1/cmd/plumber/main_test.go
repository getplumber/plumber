package main

import (
	"bytes"
	"errors"
	"fmt"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/cli/version"
	"github.com/getplumber/plumber/v1/internal/output"
)

// main has no test here: it only calls cli.Execute, exitCode and os.Exit,
// which would end the test binary. The rows of test/v1/local run it.

func TestBuildInfo(t *testing.T) {
	t.Parallel()
	type want struct {
		info version.BuildInfo // without Version, which depends on how the test binary was built
	}
	tests := []struct {
		name string
		want want
	}{
		{
			name: "test binary",
			want: want{info: version.BuildInfo{GoVersion: runtime.Version(), Commit: buildCommit, Date: buildDate}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := buildInfo()
			assert.NotEmpty(t, got.Version)
			got.Version = ""
			assert.Equal(t, tt.want.info, got)
		})
	}
}

func TestResolveVersion(t *testing.T) {
	t.Parallel()
	type want struct {
		version string
	}
	tests := []struct {
		name    string
		ldflags string
		module  string
		want    want
	}{
		{name: "ldflags wins", ldflags: "1.2.3", module: "v9.9.9", want: want{version: "1.2.3"}},
		{name: "module version", ldflags: "dev", module: "v1.4.0", want: want{version: "1.4.0"}},
		{name: "empty ldflags", ldflags: "", module: "v1.4.0", want: want{version: "1.4.0"}},
		{name: "local build", ldflags: "dev", module: "(devel)", want: want{version: "dev"}},
		{name: "no module version", ldflags: "dev", module: "", want: want{version: "dev"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.version, resolveVersion(tt.ldflags, tt.module))
		})
	}
}

func TestExitCode(t *testing.T) {
	t.Parallel()
	type want struct {
		code   int
		stderr string
	}
	tests := []struct {
		name string
		err  error
		want want
	}{
		{name: "no error", err: nil, want: want{code: output.Success}},
		{
			name: "an exit error gives its code and prints nothing",
			err:  fmt.Errorf("wrapped: %w", &output.PlumberError{Code: output.IssuesFound}),
			want: want{code: output.IssuesFound},
		},
		{
			name: "any other error is printed",
			err:  errors.New("unknown command"),
			want: want{code: output.Failure, stderr: "The command is terminated due to an error: unknown command\n"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var stderr bytes.Buffer
			assert.Equal(t, tt.want.code, exitCode(tt.err, &stderr))
			assert.Equal(t, tt.want.stderr, stderr.String())
		})
	}
}
