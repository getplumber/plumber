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

var (
	buildVersion = "dev"
	buildCommit  = "none"
	buildDate    = "unknown"
)

func main() {
	os.Exit(exitCode(cli.Execute(buildInfo()), os.Stderr))
}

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
