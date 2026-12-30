package config

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/getplumber/plumber/v1/internal/cli/flag"
	plumberconfig "github.com/getplumber/plumber/v1/internal/config"
	"github.com/getplumber/plumber/v1/internal/config/loader"
)

type migrateCommand struct {
	cmd    *cobra.Command
	config string
	loader *loader.Loader
	output string
	force  bool
}

func newMigrateCmd() *cobra.Command {
	c := &migrateCommand{loader: loader.New()}

	migrateCmd := &cobra.Command{
		Use:   "migrate",
		Short: "Rewrite a v0 configuration with the v1 key names",
		Long: `Migrate rewrites a v0 configuration file with the v1 key names. It drops the
comments and the keys v1 no longer needs. Any other key with no v1 name stops
it: delete the key, then run it again. It prints the result to stdout unless
--output names a file.

Examples:
  plumber config migrate
  plumber config migrate -c old.yaml -o .plumber.yaml --force`,
		Args: cobra.NoArgs,
		RunE: c.run,
	}

	flag.AddConfig(migrateCmd.Flags(), &c.config)
	migrateCmd.Flags().StringVarP(&c.output, "output", "o", "", "Path of the file to write (default: stdout)")
	migrateCmd.Flags().BoolVarP(&c.force, "force", "f", false, "Overwrite the file if it exists")

	c.cmd = migrateCmd

	return c.cmd
}

func (c *migrateCommand) run(cmd *cobra.Command, _ []string) error {
	path, err := c.loader.Find(c.config)
	if err != nil {
		return err
	}
	if path == "" {
		return errNoConfig
	}
	data, err := os.ReadFile(path) //nolint:gosec // the path is the configuration file the user named
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	m, err := plumberconfig.Migrate(data)
	if err != nil {
		return fmt.Errorf("migrate %s: %w", path, err)
	}
	stderr := cmd.ErrOrStderr()
	if m.Current {
		_, err = fmt.Fprintf(stderr, "%s is already a v1 configuration. Nothing to do.\n", path)
		return err
	}
	target := "stdout"
	if c.output == "" {
		_, err = cmd.OutOrStdout().Write(m.Data)
	} else {
		target = c.output
		err = writeConfig(c.output, m.Data, c.force)
	}
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stderr, "Migrated %s to %s.\n", path, target)
	if err != nil {
		return err
	}
	if m.Comments {
		_, err = fmt.Fprintln(stderr, "Comments are not kept.")
	}
	return err
}
