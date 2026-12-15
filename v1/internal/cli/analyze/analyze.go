package analyze

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/rs/zerolog"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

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

const (
	refEnv      = "PLUMBER_ANALYZE_REF"
	providerEnv = "PLUMBER_ANALYZE_PROVIDER"
)

type analyzeOptions struct {
	env.LoaderOptions

	Provider     string
	Ref          string
	Controls     []string
	SkipControls []string
	Output       string
}

type analyzeCommand struct {
	cmd  *cobra.Command
	opts analyzeOptions

	log      *zerolog.Logger
	env      *env.Env
	target   target
	ref      string
	analyzer Analyzer

	exitCode int
}

func NewCmd(log *zerolog.Logger) *cobra.Command {
	return newAnalyzeCommand(log).cmd
}

func newAnalyzeCommand(log *zerolog.Logger) *analyzeCommand {
	c := &analyzeCommand{log: log, env: env.New()}

	analyzeCmd := &cobra.Command{
		Use:   "analyze [target]",
		Short: "Analyze the CI/CD configuration of a repository",
		Long: `Analyze reads a repository at a ref through the provider's API and checks its
CI/CD configuration: the GitHub Actions workflows of a GitHub repository,
the .gitlab-ci.yml of a GitLab project. It writes the findings as JSON.

The target is <host>/<path>, a URL or a git remote:
  github.com/owner/repo
  https://gitlab.example.com/group/subgroup/project
  git@github.com:owner/repo.git
The API is always called over https: an http:// target only names the host.
Without a target, analyze reads the origin remote of the git clone in the
working directory, at its HEAD commit.

The provider comes from --provider, else from the host: github.com and
*.ghe.com are GitHub, gitlab.com is GitLab, then a host that contains
"github" or "gitlab". Else the github: or gitlab: section of .plumber.yaml
decides. Else pass --provider.

The ref is a branch, a tag or a commit SHA. It defaults to the repository's
default branch, or to HEAD when there is no target.

The token comes from GITHUB_TOKEN or GH_TOKEN on every GitHub host, and from
GITLAB_TOKEN on every GitLab host.

Environment variables, below their flag and above .plumber.yaml:
  PLUMBER_ANALYZE_PROVIDER       --provider
  PLUMBER_ANALYZE_REF            --ref
  PLUMBER_ANALYZE_MIN_SCORE      --min-score
  PLUMBER_ANALYZE_RESOLVE_DEPTH  --resolve-depth

Exit codes: 0 when there is no finding, 1 when there are findings, 2 when the
input is wrong or the analysis fails.

Examples:
  plumber analyze github.com/owner/repo
  plumber analyze gitlab.example.com/group/project --ref v1.2.0
  plumber analyze code.corp.io/group/project --provider gitlab
  plumber analyze --skip-controls container`,
		Args:               cobra.MaximumNArgs(1),
		PreRunE:            c.preRunE,
		Run:                c.execute,
		PersistentPostRunE: c.persistentPostRunE,
	}

	fs := analyzeCmd.Flags()
	fs.SortFlags = false

	fs.StringVar(&c.opts.Provider, "provider", "", "Provider of the target, github or gitlab (default: from the host)")
	fs.StringVar(&c.opts.Ref, "ref", "", "Branch, tag or commit SHA to analyze (default: the default branch, or HEAD without a target)")
	flag.AddConfig(fs, &c.opts.Config)
	fs.BoolVar(&c.opts.NoConfig, "no-config", false, "Read no configuration file, only the built-in default")
	fs.StringSliceVar(&c.opts.Controls, "controls", nil, "Run only the listed controls (comma-separated)")
	fs.StringSliceVar(&c.opts.SkipControls, "skip-controls", nil, "Run every control but the listed ones (comma-separated)")
	fs.String("min-score", "", "Lowest score that passes: a letter from A to E, or stages such as static=A,depth=C,settings=B")
	fs.String("resolve-depth", "", "Levels of includes and actions to resolve: a number, or max (default 0)")
	fs.StringVarP(&c.opts.Output, "output", "o", "", "Write the JSON report to this file instead of stdout")

	analyzeCmd.MarkFlagsMutuallyExclusive("config", "no-config")

	c.cmd = analyzeCmd

	return c
}

func (c *analyzeCommand) preRunE(cmd *cobra.Command, args []string) error {
	fs := cmd.Flags()
	if err := bindScore(c.env, fs, "analyze.min_score", "min-score", "PLUMBER_ANALYZE_MIN_SCORE", config.ParseMinScore); err != nil {
		return err
	}
	if err := bindScore(c.env, fs, "analyze.resolve_depth", "resolve-depth", "PLUMBER_ANALYZE_RESOLVE_DEPTH", config.ParseResolveDepth); err != nil {
		return err
	}
	cfg, _, err := c.env.Load(c.opts.LoaderOptions)
	if err != nil {
		return err
	}
	err = cfg.Analyze.Validate()
	if err != nil {
		return err
	}
	if len(c.opts.Controls) > 0 && len(c.opts.SkipControls) > 0 {
		return errors.New("--controls and --skip-controls can't be used together")
	}
	c.target, c.ref, err = resolveTarget(args, cmp.Or(c.opts.Ref, os.Getenv(refEnv)))
	if err != nil {
		return err
	}
	source := "--provider"
	if c.opts.Provider == "" {
		source = providerEnv
	}
	provider, err := detectProvider(cmp.Or(c.opts.Provider, os.Getenv(providerEnv)), source, c.target.host, c.env.InFile)
	if err != nil {
		return err
	}
	c.analyzer, err = factories[provider](c, cfg)
	return err
}

func bindScore[T any](e *env.Env, fs *pflag.FlagSet, key, name, variable string, parse func(string) (T, error)) error {
	f := fs.Lookup(name)
	if v := f.Value.String(); f.Changed && v != "" {
		if _, err := parse(v); err != nil {
			return fmt.Errorf("--%s: %w", name, err)
		}
	} else if v := os.Getenv(variable); v != "" {
		if _, err := parse(v); err != nil {
			return fmt.Errorf("%s: %w", variable, err)
		}
	}
	e.BindFlag(key, f)
	e.BindEnv(key, variable)
	return nil
}

func resolveTarget(args []string, ref string) (target, string, error) {
	if len(args) == 1 {
		t, err := parseTarget(args[0])
		return t, ref, err
	}
	dir, err := os.Getwd()
	if err != nil {
		return target{}, "", fmt.Errorf("no target given, and the working directory can't be read: %w", err)
	}
	t, head, err := originTarget(dir)
	if err != nil {
		return target{}, "", err
	}
	return t, cmp.Or(ref, head), nil
}

type analyzerFactory func(c *analyzeCommand, cfg *config.Config) (Analyzer, error)

var factories = map[string]analyzerFactory{
	providerGitHub: newGitHub,
	providerGitLab: newGitLab,
}

func newGitHub(c *analyzeCommand, cfg *config.Config) (Analyzer, error) {
	a, err := github.NewAnalyzer(*c.log, cfg.Github, c.target.host, c.target.path, c.ref, c.opts.Controls, c.opts.SkipControls)
	if err != nil {
		return nil, err
	}
	return a, nil
}

func newGitLab(c *analyzeCommand, cfg *config.Config) (Analyzer, error) {
	a, err := gitlab.NewAnalyzer(*c.log, cfg.Gitlab, c.target.host, c.target.path, c.ref, c.opts.Controls, c.opts.SkipControls)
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
