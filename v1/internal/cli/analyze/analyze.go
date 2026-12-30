// Package analyze is the analyze command.
package analyze

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/rs/zerolog"
	"github.com/spf13/cobra"

	"github.com/getplumber/plumber/v1/internal/analyzer/registry"
	"github.com/getplumber/plumber/v1/internal/cli/flag"
	"github.com/getplumber/plumber/v1/internal/config/loader"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/output"
	jsonreport "github.com/getplumber/plumber/v1/internal/output/json"
	textreport "github.com/getplumber/plumber/v1/internal/output/text"
	"github.com/getplumber/plumber/v1/internal/plan"
	"github.com/getplumber/plumber/v1/internal/report"
	"github.com/getplumber/plumber/v1/internal/score"
)

type analyzeOptions struct {
	Config       string
	Provider     string
	Ref          string
	Offline      bool
	Controls     []string
	SkipControls []string
	Output       string
	Findings     bool
}

type analyzeCommand struct {
	cmd  *cobra.Command
	opts analyzeOptions

	log    *zerolog.Logger
	loader *loader.Loader
	plan   *plan.Plan

	minScore int
	version  string
	target   string

	exitCode int
}

const (
	defaultMinScore = 100
	stdout          = "-"
)

const (
	short = "Analyze the CI/CD configuration of a repository"
	long  = `Analyze runs the analyzers that apply to a repository and prints one report.
There is one analyzer per block of the configuration: github (the workflows),
gitlab (.gitlab-ci.yml) and mise (its config files).

The report shows the attack paths first, with the line to fix, then the other
findings and the Plumber Score. --findings prints every finding with its fix
instead, grouped by file. -o report.json also writes the report as JSON, and
-o - prints the JSON alone.

A remote run reads a GitHub repository or a GitLab project at a ref, through
the provider's API and a partial clone of the files the analyzers read. The
target is owner/repo or group/subgroup/project, a URL or a git remote:
  owner/repo
  https://github.example.com/owner/repo
  git@gitlab.example.com:group/project.git
Without a target, analyze reads the origin remote of the git clone in the
working directory, at its HEAD commit, which must be pushed. It never analyzes the
files on disk. The ref is a branch, a tag or a commit SHA. It defaults to the
default branch, or to HEAD when there is no target.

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
root of the git clone it is in, uncommitted edits included. The github and
gitlab analyzers run when their files are there, and mise when the configuration
turns it on. It needs no token and sends no request, so imports and settings
aren't read. On GitLab it reads .gitlab-ci.yml, or the file --ci-file
or gitlab.ci.file names, and its include:local files, and it warns when other
includes aren't read. --offline takes no target, no --ref and no --provider.

--controls and --skip-controls take the path of a control in .plumber.yaml, such
as gitlab.ci.image, or of a group of controls, such as gitlab.ci.

The token comes from GITHUB_TOKEN or GH_TOKEN on GitHub, and from GITLAB_TOKEN
on GitLab.

The Plumber Score is a letter and points from 0 to 100. The letter says who can
attack the pipeline: E, anyone can today; D, a path exists, but something may
block it; C, one compromised third party is enough; B, only protections are
missing; A, nothing significant. A run needs 100 points, so any finding fails.
--min-score lowers that, with a letter or points: B is the same as 71.

Exit codes: 0 when the score is high enough, 1 when it is too low, 2 when the
input is wrong or the analysis fails, 3 when a check didn't run or a read
failed, whatever the score.

Examples:
  plumber analyze owner/repo --provider github
  plumber analyze https://gitlab.example.com/group/project --ref v1.2.0
  plumber analyze --skip-controls github.workflow.container
  plumber analyze --min-score B
  plumber analyze --findings
  plumber analyze -o report.json
  plumber analyze --offline`
)

func NewCmd(log *zerolog.Logger, version string) *cobra.Command {
	return newAnalyzeCommand(log, version).cmd
}

func newAnalyzeCommand(log *zerolog.Logger, version string) *analyzeCommand {
	c := &analyzeCommand{log: log, loader: loader.New(), version: version}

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
	for _, f := range registry.Flags() {
		fs.String(f.Name, "", f.Usage)
		c.loader.BindFlag(f.Key, fs.Lookup(f.Name))
	}
	flag.AddConfig(fs, &c.opts.Config)
	fs.StringSliceVar(&c.opts.Controls, "controls", nil, "Run only the listed controls (comma-separated): gitlab.ci.image, or a group: gitlab.ci")
	fs.StringSliceVar(&c.opts.SkipControls, "skip-controls", nil, "Run every control but the listed ones (comma-separated)")
	fs.String("min-score", "", "Lowest `score` that passes: points from 0 to 100, or a letter from A to E (default: 100, any finding fails)")
	c.loader.BindFlag("analyze.min_score", fs.Lookup("min-score"))
	fs.StringVarP(&c.opts.Output, "output", "o", "", "Write the JSON report to this file, or to stdout with -, which replaces the text report")
	fs.BoolVar(&c.opts.Findings, "findings", false, "Print every finding with its fix, grouped by file, instead of the attack paths")

	c.cmd = analyzeCmd

	return c
}

func (c *analyzeCommand) preRunE(cmd *cobra.Command, args []string) error {
	cfg, _, err := c.loader.Load(c.opts.Config)
	if err != nil {
		return err
	}
	c.minScore = defaultMinScore
	if lowest := cfg.Analyze.MinScore; lowest != nil {
		c.minScore = int(*lowest)
	}
	if len(c.opts.Controls) > 0 && len(c.opts.SkipControls) > 0 {
		return errors.New("--controls and --skip-controls can't be used together")
	}
	if c.opts.Findings && c.opts.Output == stdout {
		return errors.New("--findings changes the text report, which -o - replaces: drop one of them")
	}
	c.plan, err = c.newPlan(cmd, args, registry.Build(cfg))
	if err != nil {
		return err
	}
	if c.plan.Empty() && len(c.opts.Controls)+len(c.opts.SkipControls) > 0 {
		return errors.Join(errors.New("no control to run"), c.plan.Close())
	}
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
	err = errors.Join(err, c.plan.Close())
	if err != nil {
		c.log.Error().Msg(err.Error())
		if c.exitCode == output.Success {
			c.exitCode = output.Failure
		}
	}
}

func (c *analyzeCommand) runAndPrint(cmd *cobra.Command) error {
	if c.plan.Empty() {
		c.log.Warn().Msg("every control is turned off in the configuration: nothing to check")
	}
	c.log.Debug().Msgf("analyzers: %s", strings.Join(c.plan.Analyzers(), ", "))
	r, err := c.plan.Run(cmd.Context())
	if err != nil {
		return err
	}
	if err := c.print(cmd, r); err != nil {
		return err
	}
	c.exitCode = exitCode(r, c.minScore)
	return nil
}

func (c *analyzeCommand) print(cmd *cobra.Command, r report.Report) error {
	out := cmd.OutOrStdout()
	if c.opts.Output == stdout {
		if err := jsonreport.Write(out, r); err != nil {
			return err
		}
		c.printStats(r.Findings)
		c.printScore(r)
		c.printDegraded(r.Degraded)
		c.printUnchecked(r.Unchecked)
		return nil
	}
	if c.opts.Output != "" {
		if err := jsonreport.WriteFile(c.opts.Output, r); err != nil {
			return err
		}
	}
	return textreport.Write(out, r, textreport.Options{
		Profile:  flag.ColorProfile(cmd, out, os.Getenv),
		Findings: c.opts.Findings,
		Target:   c.target,
		Version:  c.version,
		MinScore: c.minScore,
	})
}

func (c *analyzeCommand) printStats(findings []finding.Finding) {
	if len(findings) > 0 {
		c.log.Warn().Msg(findingsMessage(len(findings)))
	}
}

func (c *analyzeCommand) printScore(r report.Report) {
	s := r.Score
	if s == nil {
		return
	}
	text := fmt.Sprintf("Plumber Score %d / 100 (%s)", s.Points, s.Grade)
	if s.Points >= c.minScore {
		c.log.Info().Msgf("%s: %s", text, score.Meaning(s.Grade))
		return
	}
	text = fmt.Sprintf("%s, below the minimum of %d: %s", text, c.minScore, score.Meaning(s.Grade))
	if len(r.Degraded) > 0 {
		c.log.Warn().Msg(text)
		return
	}
	c.log.Warn().Msgf("%s\n  %s", text, textreport.AcceptScore(*s))
}

func exitCode(r report.Report, minScore int) int {
	switch {
	case len(r.Degraded) > 0:
		return output.Degraded
	case r.Score != nil && r.Score.Points < minScore:
		return output.IssuesFound
	}
	return output.Success
}

func (c *analyzeCommand) printDegraded(degraded []report.Degradation) {
	if len(degraded) > 0 {
		c.log.Warn().Msg(textreport.Degraded(degraded))
	}
}

func (c *analyzeCommand) printUnchecked(names []string) {
	if len(names) > 0 {
		c.log.Warn().Msg(textreport.Unchecked(names))
	}
}

func findingsMessage(n int) string {
	return "found " + textreport.Plural(n, "finding", "findings")
}
