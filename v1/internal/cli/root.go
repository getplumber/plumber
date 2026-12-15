package cli

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/rs/zerolog"
	"github.com/spf13/cobra"

	"github.com/getplumber/plumber/v1/internal/cli/analyze"
	clicfg "github.com/getplumber/plumber/v1/internal/cli/config"
	"github.com/getplumber/plumber/v1/internal/cli/explain"
	"github.com/getplumber/plumber/v1/internal/cli/flag"
	"github.com/getplumber/plumber/v1/internal/cli/version"
	"github.com/getplumber/plumber/v1/internal/log"
)

func Execute(info version.BuildInfo) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return newRootCommand(info).Execute(ctx)
}

type rootCommand struct {
	cmd     *cobra.Command
	noColor bool
	level   string
	log     zerolog.Logger
}

func newRootCommand(info version.BuildInfo) *rootCommand {
	c := &rootCommand{level: os.Getenv("PLUMBER_LOG_LEVEL")}
	c.log = log.New(os.Stderr, c.level, true)

	rootCmd := &cobra.Command{
		Use:   "plumber",
		Short: "CI/CD security scanner for GitHub Actions and GitLab CI",
		Long: `Plumber scans the CI/CD configuration of a GitHub or GitLab repository for risky
patterns and security gaps: GitHub Actions workflows, GitLab CI pipelines with their
includes, and the repository settings. It reports the findings and a score.`,
		Args:          cobra.NoArgs,
		SilenceErrors: true,
		SilenceUsage:  true,
		PersistentPreRun: func(cmd *cobra.Command, _ []string) {
			c.log = log.New(cmd.ErrOrStderr(), c.level, !flag.UseColor(cmd, cmd.ErrOrStderr()))
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}

	flag.AddNoColor(rootCmd.PersistentFlags(), &c.noColor)

	rootCmd.AddCommand(
		analyze.NewCmd(&c.log),
		clicfg.NewCmd(),
		explain.NewCmd(),
		version.NewCmd(info),
	)

	c.cmd = rootCmd
	return c
}

func (c *rootCommand) Execute(ctx context.Context) error {
	return c.cmd.ExecuteContext(ctx)
}
