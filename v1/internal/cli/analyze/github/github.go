package github

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/rs/zerolog"
	"github.com/spf13/cobra"

	"github.com/getplumber/plumber/v1/internal/cli/analyze/target"
	"github.com/getplumber/plumber/v1/internal/cli/flag"
	"github.com/getplumber/plumber/v1/internal/env"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/output"
	jsonreport "github.com/getplumber/plumber/v1/internal/output/json"
	githubprovider "github.com/getplumber/plumber/v1/internal/provider/github"
	"github.com/getplumber/plumber/v1/pkg/config"
)

type Analyzer interface {
	Run(ctx context.Context) ([]finding.Finding, error)
}

type analyzeOptions struct {
	env.LoaderOptions

	Ref          string
	Static       bool
	Controls     []string
	SkipControls []string
	Output       string
}

type analyzeCommand struct {
	cmd  *cobra.Command
	opts analyzeOptions

	log      *zerolog.Logger
	env      *env.Env
	target   target.Target
	ref      string
	analyzer Analyzer

	exitCode int
}

const (
	short = "Analyze the GitHub Actions workflows of a GitHub repository"
	long  = `Analyze reads a GitHub repository at a ref through the API and checks its
GitHub Actions workflows. It writes the findings as JSON.

The target is owner/repo on github.com. On another host, such as GitHub
Enterprise, it is a URL or a git remote:
  owner/repo
  https://github.example.com/owner/repo
  git@github.example.com:owner/repo.git
The API is always called over https: an http:// target only names the host.
Without a target, analyze reads the origin remote of the git clone in the
working directory, at its HEAD commit.

The ref is a branch, a tag or a commit SHA. It defaults to the repository's
default branch, or to HEAD when there is no target.

With --static, analyze reads the workflow files of the git clone in the
working directory instead, uncommitted edits included. It needs no token and
sends no request, so imported actions, reusable workflows and repository
settings aren't read. --static takes no target and no --ref.

The token comes from GITHUB_TOKEN or GH_TOKEN.

Exit codes: 0 when there is no finding, 1 when there are findings, 2 when the
input is wrong or the analysis fails.

Examples:
  plumber analyze github owner/repo
  plumber analyze github https://github.example.com/owner/repo --ref v1.2.0
  plumber analyze github --skip-controls container
  plumber analyze github --static`
)

func NewCmd(log *zerolog.Logger) *cobra.Command {
	return newAnalyzeCommand(log).cmd
}

func newAnalyzeCommand(log *zerolog.Logger) *analyzeCommand {
	c := &analyzeCommand{log: log, env: env.New()}

	analyzeCmd := &cobra.Command{
		Use:                "github [target]",
		Short:              short,
		Long:               long,
		Args:               cobra.MaximumNArgs(1),
		PreRunE:            c.preRunE,
		Run:                c.execute,
		PersistentPostRunE: c.persistentPostRunE,
	}

	fs := analyzeCmd.Flags()
	fs.SortFlags = false

	fs.StringVar(&c.opts.Ref, "ref", "", "Branch, tag or commit SHA to analyze (default: the default branch, or HEAD without a target)")
	fs.BoolVar(&c.opts.Static, "static", false, "Read the workflows of the clone in the working directory, offline: no token, no imports or settings")
	flag.AddConfig(fs, &c.opts.Config)
	fs.StringSliceVar(&c.opts.Controls, "controls", nil, "Run only the listed controls (comma-separated)")
	fs.StringSliceVar(&c.opts.SkipControls, "skip-controls", nil, "Run every control but the listed ones (comma-separated)")
	fs.String("min-score", "", "Lowest `score` that passes, from 0 to 100 (default: 100, any finding fails)")
	c.env.BindFlag("analyze.min_score", fs.Lookup("min-score"))
	fs.StringVarP(&c.opts.Output, "output", "o", "", "Write the JSON report to this file instead of stdout")

	c.cmd = analyzeCmd

	return c
}

func (c *analyzeCommand) preRunE(_ *cobra.Command, args []string) error {
	cfg, _, err := c.env.Load(c.opts.LoaderOptions)
	if err != nil {
		return err
	}
	if len(c.opts.Controls) > 0 && len(c.opts.SkipControls) > 0 {
		return errors.New("--controls and --skip-controls can't be used together")
	}
	if c.opts.Static {
		c.analyzer, err = c.staticAnalyzer(cfg, args)
		return err
	}
	c.target, c.ref, err = target.Resolve(args, c.opts.Ref, "github.com")
	if err != nil {
		return err
	}
	err = target.CheckHost("github", c.target.Host)
	if err != nil {
		return err
	}
	c.analyzer, err = newAnalyzer(*c.log, cfg, c.target, c.ref, c.opts.Controls, c.opts.SkipControls)
	return err
}

func (c *analyzeCommand) staticAnalyzer(cfg *config.Config, args []string) (Analyzer, error) {
	if len(args) > 0 {
		return nil, errors.New("--static reads the clone in the working directory: drop the target")
	}
	if c.opts.Ref != "" {
		return nil, errors.New("--static reads the files on disk: drop --ref")
	}
	dir, err := os.Getwd()
	if err != nil {
		return nil, fmt.Errorf("--static can't read the working directory: %w", err)
	}
	t, root, err := target.Local(dir)
	if err != nil {
		return nil, err
	}
	err = target.CheckHost("github", t.Host)
	if err != nil {
		return nil, err
	}
	c.target = t
	a, err := githubprovider.NewStaticAnalyzer(*c.log, cfg.Github, root, c.opts.Controls, c.opts.SkipControls)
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

func newAnalyzer(log zerolog.Logger, cfg *config.Config, t target.Target, ref string, only, skip []string) (Analyzer, error) {
	a, err := githubprovider.NewAnalyzer(log, cfg.Github, t.Host, t.Path, ref, only, skip)
	if err != nil {
		return nil, err
	}
	return a, nil
}
