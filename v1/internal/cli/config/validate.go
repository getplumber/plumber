package config

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/getplumber/plumber/v1/internal/cli/flag"
	"github.com/getplumber/plumber/v1/internal/env"
	plumberconfig "github.com/getplumber/plumber/v1/pkg/config"
)

type validateOptions struct {
	Config string
}

type validateCommand struct {
	cmd  *cobra.Command
	opts validateOptions
	env  *env.Env
}

func newValidateCmd(e *env.Env) *cobra.Command {
	c := &validateCommand{env: e}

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

	flag.AddConfig(validateCmd.Flags(), &c.opts.Config)

	c.cmd = validateCmd

	return c.cmd
}

func (c *validateCommand) run(cmd *cobra.Command, _ []string) error {
	_, path, err := c.env.Load(env.LoaderOptions{Config: c.opts.Config})
	if err != nil {
		return err
	}
	if path == "" {
		return fmt.Errorf("no %s in the working directory or its parents: name a file with -c", plumberconfig.DefaultFile)
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Configuration %s is valid.\n", path)
	return err
}
