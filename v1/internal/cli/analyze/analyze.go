package analyze

import (
	"fmt"

	"github.com/rs/zerolog"
	"github.com/spf13/cobra"

	"github.com/getplumber/plumber/v1/internal/cli/analyze/github"
	"github.com/getplumber/plumber/v1/internal/cli/analyze/gitlab"
)

func NewCmd(log *zerolog.Logger) *cobra.Command {
	analyzeCmd := &cobra.Command{
		Use:   "analyze",
		Short: "Analyze the CI/CD configuration of a repository",
		Long: `Analyze checks the CI/CD configuration of a repository. Name its provider:
plumber analyze github for a GitHub repository, plumber analyze gitlab for a
GitLab project.`,
		Args: noTarget,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}
	analyzeCmd.AddCommand(github.NewCmd(log), gitlab.NewCmd(log))
	return analyzeCmd
}

func noTarget(_ *cobra.Command, args []string) error {
	if len(args) == 0 {
		return nil
	}
	return fmt.Errorf("unknown command %q: run plumber analyze github <target> or plumber analyze gitlab <target>", args[0])
}
