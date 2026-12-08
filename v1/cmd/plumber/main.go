// Command plumber is the rewritten Plumber CLI
// (https://github.com/orgs/getplumber/projects/1/views/18).
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"

	"github.com/getplumber/plumber/v1/internal/cli"
	"github.com/getplumber/plumber/v1/internal/cli/version"
	"github.com/getplumber/plumber/v1/internal/output"
)

// Set by -X ldflags on release builds.
var (
	buildVersion = "dev"
	buildCommit  = "none"
	buildDate    = "unknown"
)

func main() {
	os.Exit(exitCode(cli.Execute(buildInfo()), os.Stderr))
}

// exitCode returns the exit code of the process for the error of the
// command line, as golangci-lint's main does. An *output.PlumberError gives
// its code: the command already printed and logged what it had to. Any other
// error is printed to w and exits with output.Failure.
func exitCode(err error, w io.Writer) int {
	plumberErr, ok := errors.AsType[*output.PlumberError](err)
	switch {
	case err == nil:
		return output.Success
	case ok:
		return plumberErr.Code
	}
	_, _ = fmt.Fprintf(w, "The command is terminated due to an error: %v\n", err) //nolint:errcheck // nowhere left to report a failed write to stderr
	return output.Failure
}

// buildInfo returns the build info of the binary: the ldflags values, with
// the version completed from the module version Go stamps into the binary,
// so a `go install …@latest` build reports its real version.
func buildInfo() version.BuildInfo {
	info := version.BuildInfo{GoVersion: "unknown", Version: buildVersion, Commit: buildCommit, Date: buildDate}
	if bi, ok := debug.ReadBuildInfo(); ok {
		info.GoVersion = bi.GoVersion
		info.Version = resolveVersion(info.Version, bi.Main.Version)
	}
	return info
}

// resolveVersion keeps the ldflags version when there is one and otherwise
// takes the module version, without its leading v. "(devel)" is what a local
// `go build` stamps; it carries no information and leaves "dev" alone.
func resolveVersion(ldflagsVersion, moduleVersion string) string {
	if ldflagsVersion != "dev" && ldflagsVersion != "" {
		return ldflagsVersion
	}
	if moduleVersion == "" || moduleVersion == "(devel)" {
		return ldflagsVersion
	}
	return strings.TrimPrefix(moduleVersion, "v")
}
