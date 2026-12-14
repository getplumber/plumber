package cli

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/getplumber/plumber/v1/internal/cli/analyze"
	clicfg "github.com/getplumber/plumber/v1/internal/cli/config"
	"github.com/getplumber/plumber/v1/internal/cli/explain"
	"github.com/getplumber/plumber/v1/internal/cli/version"
	"github.com/getplumber/plumber/v1/internal/env"
	"github.com/getplumber/plumber/v1/internal/log"
)

func Execute(info version.BuildInfo) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return newRootCommand(info).Execute(ctx)
}

type rootCommand struct {
	cmd *cobra.Command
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
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}

	v := env.New()
	logger := log.New(os.Stderr, v)
	rootCmd.AddCommand(
		analyze.NewCmd(logger, v),
		clicfg.NewCmd(v),
		explain.NewCmd(),
		version.NewCmd(info),
	)

	c.cmd = rootCmd
	return c
}

func (c *rootCommand) Execute(ctx context.Context) error {
	return c.cmd.ExecuteContext(ctx)
}
