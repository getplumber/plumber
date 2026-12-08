// Package cli holds the plumber command line: the root command and its
// global flags. Each command group has its own package below it, and only
// these packages import cobra.
package cli

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/getplumber/plumber/v1/internal/cli/analyze"
	"github.com/getplumber/plumber/v1/internal/cli/version"
	"github.com/getplumber/plumber/v1/internal/log"
)

// Execute builds the root command, runs it with the arguments of the process
// and returns the error that ended it, for main. It prints nothing itself:
// each command prints its output and logs. An interrupt or a termination
// signal cancels the context of the command, so a request under way stops.
func Execute(info version.BuildInfo) error {
	setupEnv()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return newRootCommand(info).Execute(ctx)
}

// setupEnv configures the global viper to read the environment variables of
// the CLI: a key k reads PLUMBER_<K> (log_level reads PLUMBER_LOG_LEVEL).
// Viper isn't safe for concurrent writes, so the process calls it once,
// before any command runs, and the rest of the CLI only reads.
func setupEnv() {
	viper.SetEnvPrefix("plumber")
	viper.AutomaticEnv()
}

type rootCommand struct {
	cmd *cobra.Command
}

// newRootCommand returns the root command with its subcommands. It builds
// the logger, on stderr at the level PLUMBER_LOG_LEVEL sets, and passes it to
// the commands that log, as golangci-lint does. Command output goes to
// cobra's writers (os.Stdout and os.Stderr unless a test sets others). It
// keeps no state outside what it returns, so a test can build it as often as
// it needs.
func newRootCommand(info version.BuildInfo) *rootCommand {
	c := &rootCommand{}

	rootCmd := &cobra.Command{
		Use:   "plumber",
		Short: "CI/CD security scanner for GitHub Actions and GitLab CI",
		Long: `Plumber scans the CI/CD configuration of a GitHub or GitLab repository for risky
patterns and security gaps: GitHub Actions workflows, GitLab CI pipelines with their
includes, and the repository settings. It reports the findings and a score.`,
		Args: cobra.NoArgs,
		// main prints the error that ends a command, and an error prints no
		// usage, as in golangci-lint.
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}
	logger := log.New(os.Stderr)
	rootCmd.AddCommand(analyze.NewCmd(logger), version.NewCmd(info))

	c.cmd = rootCmd
	return c
}

// Execute runs the root command with ctx and returns the error that ended
// it, cobra's own errors included.
func (c *rootCommand) Execute(ctx context.Context) error {
	return c.cmd.ExecuteContext(ctx)
}
