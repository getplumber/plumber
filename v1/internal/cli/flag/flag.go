// Package flag holds the flags that several commands share.
package flag

import (
	"fmt"

	"github.com/rs/zerolog"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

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

func NoColor(cmd *cobra.Command) bool {
	noColor, err := cmd.Flags().GetBool(noColorName)
	return err == nil && noColor
}
