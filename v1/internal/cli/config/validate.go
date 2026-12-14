package config

import (
	"fmt"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

type validateOptions struct {
	Config string
}

type validateCommand struct {
	cmd  *cobra.Command
	opts validateOptions
	v    *viper.Viper
}

func newValidateCmd(v *viper.Viper) *cobra.Command {
	c := &validateCommand{v: v}

	validateCmd := &cobra.Command{
		Use:   "validate",
		Short: "Check a configuration file",
		Long: `Validate reads a configuration file on top of the built-in default and reports
the first error: a YAML syntax error, a version other than "3.0", a file of
the old CLI, an unknown key or a value of the wrong type.

Examples:
  plumber config validate
  plumber config validate -c custom-plumber.yaml`,
		Args: cobra.NoArgs,
		RunE: c.run,
	}

	AddConfigFlag(validateCmd.Flags(), &c.opts.Config)

	c.cmd = validateCmd

	return c.cmd
}

func (c *validateCommand) run(cmd *cobra.Command, _ []string) error {
	if _, err := Load(c.v, c.opts.Config, true); err != nil {
		return err
	}
	_, err := fmt.Fprintf(cmd.OutOrStdout(), "Configuration %s is valid.\n", c.opts.Config)
	return err
}
