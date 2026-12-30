// Package flag holds the flags that several commands share.
package flag

import (
	"fmt"
	"io"
	"os"

	"github.com/muesli/termenv"
	"github.com/rs/zerolog"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"golang.org/x/term"

	"github.com/getplumber/plumber/v1/internal/config"
	"github.com/getplumber/plumber/v1/internal/log"
)

const (
	noColorName  = "no-color"
	logLevelName = "log-level"
)

func AddConfig(fs *pflag.FlagSet, path *string) {
	fs.StringVarP(path, "config", "c", "", "Path to the configuration file (default: "+config.DefaultFile+" in the working directory or a parent)")
}

func AddNoColor(fs *pflag.FlagSet) {
	fs.Bool(noColorName, false, "Print without colors (default: colors on a terminal and in GitHub and GitLab CI logs)")
}

func AddLogLevel(fs *pflag.FlagSet) {
	fs.String(logLevelName, "info", "Log level: debug, info, warn or error")
}

func LogLevel(cmd *cobra.Command) (zerolog.Level, error) {
	name, err := cmd.Flags().GetString(logLevelName)
	if err != nil {
		return zerolog.NoLevel, err
	}
	level, err := log.ParseLevel(name)
	if err != nil {
		return zerolog.NoLevel, fmt.Errorf("--%s: %w", logLevelName, err)
	}
	return level, nil
}

func UseColor(cmd *cobra.Command, w io.Writer) bool {
	return ColorProfile(cmd, w, os.Getenv) != termenv.Ascii
}

func ColorProfile(cmd *cobra.Command, w io.Writer, getenv func(string) string) termenv.Profile {
	if noColor, err := cmd.Flags().GetBool(noColorName); err == nil && noColor || getenv("NO_COLOR") != "" {
		return termenv.Ascii
	}
	f, ok := w.(*os.File)
	if !ok {
		return termenv.Ascii
	}
	if term.IsTerminal(int(f.Fd())) {
		return terminalProfile(getenv)
	}
	if info, err := f.Stat(); err != nil || info.Mode().IsRegular() {
		return termenv.Ascii
	}
	return ciProfile(getenv)
}

type environment func(string) string

func (environment) Environ() []string { return nil }

func (e environment) Getenv(name string) string { return e(name) }

func terminalProfile(getenv func(string) string) termenv.Profile {
	return termenv.NewOutput(io.Discard, termenv.WithTTY(true), termenv.WithEnvironment(environment(getenv))).ColorProfile()
}

func ciProfile(getenv func(string) string) termenv.Profile {
	if getenv("GITHUB_ACTIONS") == "true" || getenv("GITLAB_CI") == "true" {
		return termenv.ANSI256
	}
	return termenv.Ascii
}
