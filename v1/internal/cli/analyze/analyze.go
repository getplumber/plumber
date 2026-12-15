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
	"github.com/getplumber/plumber/v1/pkg/config"
)

type Analyzer interface {
	Run(ctx context.Context) ([]finding.Finding, error)
}

const refEnv = "PLUMBER_ANALYZE_REF"

type analyzeOptions struct {
	env.LoaderOptions

	Ref          string
	Controls     []string
	SkipControls []string
	Output       string
}

type analyzeCommand struct {
	cmd  *cobra.Command
	spec providerSpec
	opts analyzeOptions

	log      *zerolog.Logger
	env      *env.Env
	target   target
	ref      string
	analyzer Analyzer

	exitCode int
}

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
	for _, p := range providers {
		analyzeCmd.AddCommand(newAnalyzeCommand(log, p).cmd)
	}
	return analyzeCmd
}

func noTarget(_ *cobra.Command, args []string) error {
	if len(args) == 0 {
		return nil
	}
	return fmt.Errorf("unknown command %q: run plumber analyze github <target> or plumber analyze gitlab <target>", args[0])
}

func newAnalyzeCommand(log *zerolog.Logger, p providerSpec) *analyzeCommand {
	c := &analyzeCommand{log: log, env: env.New(), spec: p}

	analyzeCmd := &cobra.Command{
		Use:                p.name + " [target]",
		Short:              p.short,
		Long:               p.long,
		Args:               cobra.MaximumNArgs(1),
		PreRunE:            c.preRunE,
		Run:                c.execute,
		PersistentPostRunE: c.persistentPostRunE,
	}

	fs := analyzeCmd.Flags()
	fs.SortFlags = false

	fs.StringVar(&c.opts.Ref, "ref", "", "Branch, tag or commit SHA to analyze (default: the default branch, or HEAD without a target)")
	flag.AddConfig(fs, &c.opts.Config)
	fs.BoolVar(&c.opts.NoConfig, "no-config", false, "Read no configuration file, only the built-in default")
	fs.StringSliceVar(&c.opts.Controls, "controls", nil, "Run only the listed controls (comma-separated)")
	fs.StringSliceVar(&c.opts.SkipControls, "skip-controls", nil, "Run every control but the listed ones (comma-separated)")
	fs.String("min-score", "", "Lowest score that passes: a letter from A to E, or stages such as static=A,depth=C,settings=B")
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
	cfg, _, err := c.env.Load(c.opts.LoaderOptions)
	if err != nil {
		return err
	}
	if len(c.opts.Controls) > 0 && len(c.opts.SkipControls) > 0 {
		return errors.New("--controls and --skip-controls can't be used together")
	}
	c.target, c.ref, err = resolveTarget(args, cmp.Or(c.opts.Ref, os.Getenv(refEnv)), c.spec.host)
	if err != nil {
		return err
	}
	err = checkHost(c.spec, c.target.host)
	if err != nil {
		return err
	}
	c.analyzer, err = c.spec.factory(c, cfg)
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

func resolveTarget(args []string, ref, defaultHost string) (target, string, error) {
	if len(args) == 1 {
		t, err := parseTarget(args[0], defaultHost)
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
