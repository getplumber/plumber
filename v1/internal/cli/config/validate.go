package config

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/getplumber/plumber/v1/internal/cli/flag"
	"github.com/getplumber/plumber/v1/internal/config/loader"
)

type validateCommand struct {
	cmd    *cobra.Command
	config string
	loader *loader.Loader
}

func newValidateCmd() *cobra.Command {
	c := &validateCommand{loader: loader.New()}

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

	flag.AddConfig(validateCmd.Flags(), &c.config)

	c.cmd = validateCmd

	return c.cmd
}

func (c *validateCommand) run(cmd *cobra.Command, _ []string) error {
	_, path, err := load(c.loader, c.config)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Configuration %s is valid.\n", path)
	return err
}
