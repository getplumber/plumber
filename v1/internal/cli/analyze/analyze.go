package analyze

import (
	"context"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/rs/zerolog"
	"github.com/spf13/cobra"

	"github.com/getplumber/plumber/v1/internal/cli/flag"
	"github.com/getplumber/plumber/v1/internal/env"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/output"
	jsonreport "github.com/getplumber/plumber/v1/internal/output/json"
	"github.com/getplumber/plumber/v1/internal/provider/github"
	"github.com/getplumber/plumber/v1/internal/provider/gitlab"
	"github.com/getplumber/plumber/v1/pkg/config"
)

type Analyzer interface {
	Run(ctx context.Context) ([]finding.Finding, error)
}

type analyzeOptions struct {
	env.LoaderOptions

	Branch   string
	Controls []string
	Output   string
}

type analyzeCommand struct {
	cmd  *cobra.Command
	opts analyzeOptions

	log      zerolog.Logger
	env      *env.Env
	host     string
	path     string
	analyzer Analyzer

	exitCode int
}

func NewCmd(log zerolog.Logger) *cobra.Command {
	return newCmd(log, env.New())
}

func newCmd(log zerolog.Logger, e *env.Env) *cobra.Command {
	c := &analyzeCommand{log: log, env: e}

	analyzeCmd := &cobra.Command{
		Use:   "analyze <target>",
		Short: "Analyze the CI/CD configuration of a repository",
		Long: `Analyze reads TARGET at a branch through the provider's API and checks its
CI/CD configuration: the GitHub Actions workflows of a GitHub repository,
the .gitlab-ci.yml of a GitLab project. TARGET is <host>/<path>, such as
github.com/owner/repo or gitlab.com/group/project. It writes the findings as
JSON, and exits 1 when there are any and 2 when the analysis fails.

The token comes from GITHUB_TOKEN or GH_TOKEN for github.com, and from
GITLAB_TOKEN for gitlab.com.`,
		Args:               c.readArgs,
		PreRunE:            c.preRunE,
		Run:                c.execute,
		PersistentPostRunE: c.persistentPostRunE,
	}

	fs := analyzeCmd.Flags()
	fs.SortFlags = false

	fs.StringVar(&c.opts.Branch, "branch", "", "Branch to analyze (defaults to the repository's default branch)")
	flag.AddConfig(fs, &c.opts.Config)
	fs.BoolVar(&c.opts.NoConfig, "no-config", false, "Read no configuration file, only the built-in default")
	fs.StringSliceVar(&c.opts.Controls, "controls", nil, "Run only the listed controls (comma-separated)")
	fs.StringVarP(&c.opts.Output, "output", "o", "", "Write the JSON report to this file instead of stdout")

	analyzeCmd.MarkFlagsMutuallyExclusive("config", "no-config")

	c.cmd = analyzeCmd

	return c.cmd
}

func (c *analyzeCommand) readArgs(_ *cobra.Command, args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("analyze takes one target, <host>/<path> such as github.com/owner/repo (got %d arguments)", len(args))
	}
	s := args[0]
	rest := s
	if scheme, after, ok := strings.Cut(s, "://"); ok {
		if !strings.EqualFold(scheme, "https") && !strings.EqualFold(scheme, "http") {
			return fmt.Errorf("a target's scheme is https:// or http:// (got %q)", s)
		}
		rest = after
	}
	rest = strings.TrimSuffix(strings.TrimSuffix(rest, "/"), ".git")
	host, path, ok := strings.Cut(rest, "/")
	if !ok || host == "" || !strings.Contains(host, ".") || slices.Contains(strings.Split(path, "/"), "") {
		return fmt.Errorf("a target is <host>/<path>, such as github.com/owner/repo (got %q)", s)
	}
	c.host, c.path = strings.TrimPrefix(strings.ToLower(host), "www."), path
	return nil
}

func (c *analyzeCommand) preRunE(*cobra.Command, []string) error {
	cfg, _, err := c.env.Load(c.opts.LoaderOptions)
	if err != nil {
		return err
	}
	a, err := c.newAnalyzer(cfg, c.host, c.path)
	if err != nil {
		return err
	}
	c.analyzer = a
	return nil
}

type analyzerFactory func(c *analyzeCommand, cfg *config.Config, host, path string) (Analyzer, error)

var factories = map[string]analyzerFactory{
	"github.com": newGitHub,
	"gitlab.com": newGitLab,
}

func (c *analyzeCommand) newAnalyzer(cfg *config.Config, host, path string) (Analyzer, error) {
	factory, ok := factories[host]
	if !ok {
		return nil, fmt.Errorf("no analyzer for host %s (supported: %s)", host, strings.Join(slices.Sorted(maps.Keys(factories)), ", "))
	}
	return factory(c, cfg, host, path)
}

func newGitHub(c *analyzeCommand, cfg *config.Config, _, path string) (Analyzer, error) {
	a, err := github.NewAnalyzer(c.log, cfg.Github, path, c.opts.Branch, c.opts.Controls)
	if err != nil {
		return nil, err
	}
	return a, nil
}

func newGitLab(c *analyzeCommand, cfg *config.Config, host, path string) (Analyzer, error) {
	a, err := gitlab.NewAnalyzer(c.log, cfg.Gitlab, host, path, c.opts.Branch, c.opts.Controls)
	if err != nil {
		return nil, err
	}
	return a, nil
}

func (c *analyzeCommand) persistentPostRunE(*cobra.Command, []string) error {
	if c.exitCode == output.Success {
		return nil
	}
	return &output.PlumberError{Code: c.exitCode}
}

func (c *analyzeCommand) execute(cmd *cobra.Command, _ []string) {
	if err := c.runAndPrint(cmd); err != nil {
		c.log.Error().Msg(err.Error())
		if c.exitCode == output.Success {
			c.exitCode = output.Failure
		}
	}
}

func (c *analyzeCommand) runAndPrint(cmd *cobra.Command) error {
	findings, err := c.analyzer.Run(cmd.Context())
	if err != nil {
		return err
	}
	if err := c.print(cmd.OutOrStdout(), findings); err != nil {
		return err
	}
	c.printStats(findings)
	c.setExitCodeIfIssuesFound(findings)
	return nil
}

func (c *analyzeCommand) print(w io.Writer, findings []finding.Finding) error {
	if c.opts.Output != "" {
		return jsonreport.WriteFile(c.opts.Output, findings)
	}
	return jsonreport.Write(w, findings)
}

func (c *analyzeCommand) printStats(findings []finding.Finding) {
	if len(findings) > 0 {
		c.log.Warn().Msg(findingsMessage(len(findings)))
	}
}

func (c *analyzeCommand) setExitCodeIfIssuesFound(findings []finding.Finding) {
	if len(findings) > 0 {
		c.exitCode = output.IssuesFound
	}
}

func findingsMessage(n int) string {
	if n == 1 {
		return "found 1 finding"
	}
	return fmt.Sprintf("found %d findings", n)
}
