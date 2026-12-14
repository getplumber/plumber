package cli

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	cobra_usage "github.com/jdx/usage/integrations/cobra"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/getplumber/plumber/v1/internal/cli/analyze"
	clicfg "github.com/getplumber/plumber/v1/internal/cli/config"
	"github.com/getplumber/plumber/v1/internal/cli/explain"
	"github.com/getplumber/plumber/v1/internal/cli/version"
	"github.com/getplumber/plumber/v1/internal/log"
)

func Execute(info version.BuildInfo) error {
	setupEnv()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return newRootCommand(info).Execute(ctx)
}

func setupEnv() {
	viper.SetEnvPrefix("plumber")
	viper.AutomaticEnv()
}

type rootOptions struct {
	UsageSpec bool
}

type rootCommand struct {
	cmd  *cobra.Command
	opts rootOptions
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
		RunE:          c.execute,
	}

	fs := rootCmd.Flags()
	fs.BoolVar(&c.opts.UsageSpec, "usage-spec", false, "Print the usage spec of the commands")
	fs.Lookup("usage-spec").Hidden = true

	logger := log.New(os.Stderr)
	rootCmd.AddCommand(analyze.NewCmd(logger, viper.GetViper()), clicfg.NewCmd(viper.GetViper()), explain.NewCmd(), version.NewCmd(info))

	c.cmd = rootCmd
	return c
}

func (c *rootCommand) execute(cmd *cobra.Command, _ []string) error {
	if !c.opts.UsageSpec {
		return cmd.Help()
	}
	_, err := fmt.Fprint(cmd.OutOrStdout(), cobra_usage.Generate(cmd))
	return err
}

func (c *rootCommand) Execute(ctx context.Context) error {
	return c.cmd.ExecuteContext(ctx)
}
