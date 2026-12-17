package analyze

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/rs/zerolog"
	"github.com/spf13/cobra"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/actions"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/ci"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise"
	"github.com/getplumber/plumber/v1/internal/cli/flag"
	"github.com/getplumber/plumber/v1/internal/env"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/output"
	jsonreport "github.com/getplumber/plumber/v1/internal/output/json"
)

func Analyzers() []analyzer.Analyzer {
	return analyzers("")
}

func analyzers(ciFile string) []analyzer.Analyzer {
	return []analyzer.Analyzer{actions.Analyzer{}, ci.Analyzer{File: ciFile}, mise.Analyzer{}}
}

type analyzeOptions struct {
	env.LoaderOptions

	Provider     string
	Ref          string
	Offline      bool
	Controls     []string
	SkipControls []string
	Output       string
}

type analyzeCommand struct {
	cmd  *cobra.Command
	opts analyzeOptions

	log       *zerolog.Logger
	env       *env.Env
	input     analyzer.Input
	analyzers []analyzer.Analyzer
	ciFile    string
	plan      *analyzer.Plan
	root      *os.Root

	exitCode int
}

const (
	short = "Analyze the CI/CD configuration of a repository"
	long  = `Analyze runs the analyzers that apply to a repository and writes their
findings as one JSON report. The analyzers are github-actions (the workflows),
gitlab-ci (.gitlab-ci.yml) and mise (its config files).

A remote run reads a GitHub repository or a GitLab project at a ref, through
the provider's API and a partial clone of the files the analyzers read. The
target is owner/repo or group/subgroup/project, a URL or a git remote:
  owner/repo
  https://github.example.com/owner/repo
  git@gitlab.example.com:group/project.git
Without a target, analyze reads the origin remote of the git clone in the
working directory, at its HEAD commit. The ref is a branch, a tag or a commit
SHA. It defaults to the default branch, or to HEAD when there is no target.

The provider is GitHub or GitLab. It comes from --provider, or else from the
host: github.com, *.ghe.com and gitlab.com, then a host with github or gitlab
in its name. Else it comes from the configuration file when it has only a
github or only a gitlab block. A path such as owner/repo is on github.com or
gitlab.com.

On GitLab, a remote run asks GitLab for the resolved pipeline: the CI file the
project names, with its includes, extends and references merged. Each finding
points at the file that defines its job, an included file too. Images are
expanded with the YAML variables and the CI/CD variables the token can read.

With --offline, analyze reads the files of the working directory, or of the
root of the git clone it is in, uncommitted edits included. Each analyzer whose
files are there runs. It needs no token and sends no request, so imports and
settings aren't read. On GitLab it reads .gitlab-ci.yml, or the file --ci-file
or gitlab.ci_file names, and its include:local files, and it warns when other
includes aren't read. --offline takes no target, no --ref and no --provider.

--controls and --skip-controls take a control alone, such as container, for
every analyzer that has it, or after the block of .plumber.yaml it is in, such
as github.container.

The token comes from GITHUB_TOKEN or GH_TOKEN on GitHub, and from GITLAB_TOKEN
on GitLab.

Exit codes: 0 when there is no finding, 1 when there are findings, 2 when the
input is wrong or the analysis fails.

Examples:
  plumber analyze owner/repo --provider github
  plumber analyze https://gitlab.example.com/group/project --ref v1.2.0
  plumber analyze --skip-controls github.container
  plumber analyze --offline`
)

func NewCmd(log *zerolog.Logger) *cobra.Command {
	return newAnalyzeCommand(log).cmd
}

func newAnalyzeCommand(log *zerolog.Logger) *analyzeCommand {
	c := &analyzeCommand{log: log, env: env.New()}

	analyzeCmd := &cobra.Command{
		Use:                "analyze [target]",
		Short:              short,
		Long:               long,
		Args:               cobra.MaximumNArgs(1),
		PreRunE:            c.preRunE,
		Run:                c.execute,
		PersistentPostRunE: c.persistentPostRunE,
	}

	fs := analyzeCmd.Flags()
	fs.SortFlags = false

	fs.StringVar(&c.opts.Provider, "provider", "", "Provider of the target: github or gitlab (default: from the host)")
	fs.StringVar(&c.opts.Ref, "ref", "", "Branch, tag or commit SHA to analyze (default: the default branch, or HEAD without a target)")
	fs.BoolVar(&c.opts.Offline, "offline", false, "Read the files of the working directory: no provider, no token, no imports or settings")
	fs.String("ci-file", "", "With --offline, the GitLab CI `file` to read (default: .gitlab-ci.yml)")
	c.env.BindFlag("gitlab.ci_file", fs.Lookup("ci-file"))
	flag.AddConfig(fs, &c.opts.Config)
	fs.StringSliceVar(&c.opts.Controls, "controls", nil, "Run only the listed controls (comma-separated): container, or github.container")
	fs.StringSliceVar(&c.opts.SkipControls, "skip-controls", nil, "Run every control but the listed ones (comma-separated)")
	fs.String("min-score", "", "Lowest `score` that passes, from 0 to 100 (default: 100, any finding fails)")
	c.env.BindFlag("analyze.min_score", fs.Lookup("min-score"))
	fs.StringVarP(&c.opts.Output, "output", "o", "", "Write the JSON report to this file instead of stdout")

	c.cmd = analyzeCmd

	return c
}

func (c *analyzeCommand) preRunE(cmd *cobra.Command, args []string) error {
	cfg, _, err := c.env.Load(c.opts.LoaderOptions)
	if err != nil {
		return err
	}
	if len(c.opts.Controls) > 0 && len(c.opts.SkipControls) > 0 {
		return errors.New("--controls and --skip-controls can't be used together")
	}
	c.input = analyzer.Input{Log: *c.log}
	if c.opts.Offline {
		c.ciFile = cfg.Gitlab.CIFile
		c.analyzers = analyzers(c.ciFile)
		err = c.offline(cmd, args)
	} else {
		c.analyzers = Analyzers()
		err = c.remote(cmd, args)
	}
	if err == nil {
		c.plan, err = analyzer.NewPlan(c.analyzers, c.input, cfg, c.opts.Controls, c.opts.SkipControls)
	}
	if err == nil && c.plan.Empty() && len(c.opts.Controls)+len(c.opts.SkipControls) > 0 {
		err = errors.New("no control to run")
	}
	if err != nil {
		return errors.Join(err, c.close())
	}
	return nil
}

func (c *analyzeCommand) offline(cmd *cobra.Command, args []string) error {
	if err := offlineUsage(args, c.opts.Ref, c.opts.Provider); err != nil {
		return err
	}
	dir, err := offlineRoot(cmd.Context())
	if err != nil {
		return err
	}
	c.root, err = os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("--offline can't read %s: %w", dir, err)
	}
	c.input.Files = c.root.FS()
	if !slices.ContainsFunc(c.analyzers, func(a analyzer.Analyzer) bool { return a.Applies(c.input) }) {
		return fmt.Errorf("nothing to analyze in %s: no .github/workflows, %s or mise config", dir, cmp.Or(c.ciFile, ci.ConfigPath))
	}
	return nil
}

func (c *analyzeCommand) remote(cmd *cobra.Command, args []string) error {
	if cmd.Flags().Changed("ci-file") {
		return errors.New("--ci-file works with --offline only: a remote run reads the CI file the GitLab project names")
	}
	r, err := lookup(cmd.Context(), args, c.opts.Ref, c.opts.Provider, c.env.InFile)
	if err != nil {
		return err
	}
	p, err := r.open(*c.log)
	if err != nil {
		return err
	}
	c.input.Provider = p
	return nil
}

func (c *analyzeCommand) persistentPostRunE(*cobra.Command, []string) error {
	if c.exitCode == output.Success {
		return nil
	}
	return &output.PlumberError{Code: c.exitCode}
}

func (c *analyzeCommand) execute(cmd *cobra.Command, _ []string) {
	err := c.runAndPrint(cmd)
	err = errors.Join(err, c.close())
	if err != nil {
		c.log.Error().Msg(err.Error())
		if c.exitCode == output.Success {
			c.exitCode = output.Failure
		}
	}
}

func (c *analyzeCommand) close() error {
	var errs []error
	if c.input.Provider != nil {
		errs = append(errs, c.input.Provider.Close())
	}
	if c.root != nil {
		errs = append(errs, c.root.Close())
	}
	return errors.Join(errs...)
}

func (c *analyzeCommand) runAndPrint(cmd *cobra.Command) error {
	if c.plan.Empty() {
		c.log.Warn().Msg("every control is turned off in the configuration: nothing to check")
	} else if !c.input.Offline() {
		files, err := c.input.Provider.Files(cmd.Context(), c.plan.Paths())
		if err != nil {
			return err
		}
		c.input.Files = files
	}
	c.log.Debug().Msgf("analyzers: %s", strings.Join(c.plan.Analyzers(), ", "))
	findings, err := c.plan.Run(cmd.Context(), c.input)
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
