// Package terminal chooses the colors that an output can show.
package terminal

import (
	"io"
	"os"

	"github.com/muesli/termenv"
	"golang.org/x/term"
)

func UseColor(noColor bool, w io.Writer) bool {
	return ColorProfile(noColor, w, os.Getenv) != termenv.Ascii
}

func ColorProfile(noColor bool, w io.Writer, getenv func(string) string) termenv.Profile {
	if noColor || getenv("NO_COLOR") != "" {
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
