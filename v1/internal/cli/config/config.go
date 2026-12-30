// Package config holds the config commands: validate, diff, generate and migrate.
package config

import (
	"errors"

	"github.com/spf13/cobra"

	plumberconfig "github.com/getplumber/plumber/v1/internal/config"
	"github.com/getplumber/plumber/v1/internal/config/loader"
)

func NewCmd() *cobra.Command {
	configCmd := &cobra.Command{
		Use:   "config",
		Short: "Manage the .plumber.yaml configuration",
		Long: `Commands that read and check the .plumber.yaml configuration. A file is read
on top of the built-in default: a key it leaves out keeps its default value.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}
	configCmd.AddCommand(newDiffCmd(), newGenerateCmd(), newMigrateCmd(), newValidateCmd())
	return configCmd
}

var errNoConfig = errors.New("no " + plumberconfig.DefaultFile + " in the working directory or its parents: name a file with -c")

func load(l *loader.Loader, file string) (*plumberconfig.Config, string, error) {
	cfg, path, err := l.Load(file)
	if err != nil {
		return nil, "", err
	}
	if path == "" {
		return nil, "", errNoConfig
	}
	return cfg, path, nil
}
