package config

import (
	"cmp"
	"fmt"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/getplumber/plumber/v1/internal/env"
	plumberconfig "github.com/getplumber/plumber/v1/pkg/config"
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
	path := cmp.Or(c.opts.Config, c.v.GetString(env.ConfigKey), plumberconfig.DefaultFile)
	if _, err := env.Load(c.v, path); err != nil {
		return err
	}
	_, err := fmt.Fprintf(cmd.OutOrStdout(), "Configuration %s is valid.\n", path)
	return err
}
