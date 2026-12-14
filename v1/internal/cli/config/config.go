package config

import (
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

func NewCmd(v *viper.Viper) *cobra.Command {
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
	configCmd.AddCommand(newValidateCmd(v))
	return configCmd
}
