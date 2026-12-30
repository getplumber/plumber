// Package cli builds the root command.
package cli

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"syscall"

	"github.com/rs/zerolog"
	"github.com/spf13/cobra"

	"github.com/getplumber/plumber/v1/internal/cli/analyze"
	clicfg "github.com/getplumber/plumber/v1/internal/cli/config"
	"github.com/getplumber/plumber/v1/internal/cli/explain"
	"github.com/getplumber/plumber/v1/internal/cli/flag"
	"github.com/getplumber/plumber/v1/internal/cli/terminal"
	"github.com/getplumber/plumber/v1/internal/cli/version"
	"github.com/getplumber/plumber/v1/internal/exitcode"
	"github.com/getplumber/plumber/v1/internal/log"
)

func Execute(info version.BuildInfo) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return newRootCommand(info).Execute(ctx)
}

type rootCommand struct {
	cmd *cobra.Command
	log zerolog.Logger
}

func newRootCommand(info version.BuildInfo) *rootCommand {
	c := &rootCommand{}

	rootCmd := &cobra.Command{
		Use:   "plumber",
		Short: "CI/CD security scanner for GitHub Actions and GitLab CI",
		Long: `Plumber scans the CI/CD configuration of a GitHub or GitLab repository for risky
patterns and security gaps: GitHub Actions workflows, GitLab CI pipelines with their
includes, and the repository settings. It reports the findings and a score.`,
		Args:          cobra.NoArgs,
		SilenceErrors: true,
		SilenceUsage:  true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			level, err := flag.LogLevel(cmd)
			if err != nil {
				return err
			}
			c.log = newLogger(cmd, level)
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}

	flag.AddNoColor(rootCmd.PersistentFlags())
	flag.AddLogLevel(rootCmd.PersistentFlags())
	_ = rootCmd.RegisterFlagCompletionFunc("log-level", cobra.FixedCompletions([]string{"debug", "info", "warn", "error"}, cobra.ShellCompDirectiveNoFileComp)) //nolint:errcheck // it fails only when the flag is missing or already has a completion

	rootCmd.AddCommand(
		analyze.NewCmd(&c.log, info.Version),
		clicfg.NewCmd(),
		explain.NewCmd(),
		version.NewCmd(info),
	)

	c.cmd = rootCmd
	return c
}

func (c *rootCommand) Execute(ctx context.Context) error {
	cmd, err := c.cmd.ExecuteContextC(ctx)
	if _, reported := errors.AsType[*exitcode.Error](err); err != nil && !reported {
		logger := newLogger(cmd, zerolog.ErrorLevel)
		logger.Error().Msg(err.Error())
	}
	return err
}

func newLogger(cmd *cobra.Command, level zerolog.Level) zerolog.Logger {
	w := cmd.ErrOrStderr()
	return log.New(w, level, terminal.UseColor(flag.NoColor(cmd), w))
}
