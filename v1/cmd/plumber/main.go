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
	"github.com/getplumber/plumber/v1/internal/exitcode"
)

var (
	buildVersion = "dev"
	buildCommit  = "none"
	buildDate    = "unknown"
)

func main() {
	os.Exit(exitCode(cli.Execute(buildInfo()), os.Stderr))
}

func exitCode(err error, w io.Writer) int {
	exitErr, ok := errors.AsType[*exitcode.Error](err)
	switch {
	case err == nil:
		return exitcode.Passed
	case ok:
		return exitErr.Code
	}
	_, _ = fmt.Fprintf(w, "The command is terminated due to an error: %v\n", err) //nolint:errcheck // nowhere left to report a failed write to stderr
	return exitcode.Fatal
}

func buildInfo() version.BuildInfo {
	info := version.BuildInfo{GoVersion: "unknown", Version: buildVersion, Commit: buildCommit, Date: buildDate}
	if bi, ok := debug.ReadBuildInfo(); ok {
		info.GoVersion = bi.GoVersion
		info.Version = resolveVersion(info.Version, bi.Main.Version)
	}
	return info
}

func resolveVersion(ldflagsVersion, moduleVersion string) string {
	if ldflagsVersion != "dev" && ldflagsVersion != "" {
		return ldflagsVersion
	}
	if moduleVersion == "" || moduleVersion == "(devel)" {
		return ldflagsVersion
	}
	return strings.TrimPrefix(moduleVersion, "v")
}
