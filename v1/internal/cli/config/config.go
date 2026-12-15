package config

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/getplumber/plumber/v1/internal/env"
	plumberconfig "github.com/getplumber/plumber/v1/pkg/config"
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
	configCmd.AddCommand(newDiffCmd(), newGenerateCmd(), newValidateCmd())
	return configCmd
}

func load(e *env.Env, opts env.LoaderOptions) (*plumberconfig.Config, string, error) {
	cfg, path, err := e.Load(opts)
	if err != nil {
		return nil, "", err
	}
	if path == "" {
		return nil, "", fmt.Errorf("no %s in the working directory or its parents: name a file with -c", plumberconfig.DefaultFile)
	}
	return cfg, path, nil
}
