package config

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/getplumber/plumber/v1/internal/cli/flag"
	"github.com/getplumber/plumber/v1/internal/env"
)

type validateCommand struct {
	cmd  *cobra.Command
	opts env.LoaderOptions
	env  *env.Env
}

func newValidateCmd() *cobra.Command {
	c := &validateCommand{env: env.New()}

	validateCmd := &cobra.Command{
		Use:   "validate",
		Short: "Check a configuration file",
		Long: `Validate reads a configuration file on top of the built-in default and reports
the first error: a YAML syntax error, a version other than "3.0", a file of
the old CLI, an unknown key, a value of the wrong type, or a min_score depth
gate while resolve_depth is 0.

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
	cfg, path, err := load(c.env, c.opts)
	if err != nil {
		return err
	}
	if err = cfg.Analyze.Validate(); err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Configuration %s is valid.\n", path)
	return err
}
