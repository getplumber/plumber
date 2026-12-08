// Package analyze holds the analyze command. It takes only the inputs the
// rewrite handles so far (step 2 of docs/project-structure.md): a remote
// target, its branch, the controls to run and the JSON report's path. It
// reads the target's host, runs the Analyzer of its provider, prints the
// report and keeps the exit code, as golangci-lint's run command does.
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

	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/output"
	jsonreport "github.com/getplumber/plumber/v1/internal/output/json"
	"github.com/getplumber/plumber/v1/internal/provider/github"
	"github.com/getplumber/plumber/v1/internal/provider/gitlab"
)

// Analyzer analyzes one repository of a provider and returns its findings.
// internal/provider/github and internal/provider/gitlab implement it.
type Analyzer interface {
	Run(ctx context.Context) ([]finding.Finding, error)
}

type analyzeOptions struct {
	Branch   string
	Controls []string
	Output   string
}

type analyzeCommand struct {
	cmd  *cobra.Command
	opts analyzeOptions

	log zerolog.Logger
	// analyzer is the provider's analyzer of the target, which readArgs
	// picks.
	analyzer Analyzer

	exitCode int
}

// NewCmd returns the analyze command, which logs to log. It prints the
// report itself and returns an *output.PlumberError when the process must
// exit with another code than 0.
func NewCmd(log zerolog.Logger) *cobra.Command {
	c := &analyzeCommand{log: log}

	analyzeCmd := &cobra.Command{
		Use:   "analyze TARGET",
		Short: "Analyze the CI/CD configuration of a repository",
		Long: `Analyze reads TARGET at a branch through the provider's API and checks its
CI/CD configuration: the GitHub Actions workflows of a GitHub repository,
the .gitlab-ci.yml of a GitLab project. TARGET is <host>/<path>, such as
github.com/owner/repo or gitlab.com/group/project. It writes the findings as
JSON, and exits 1 when there are any and 2 when the analysis fails.

The token comes from GITHUB_TOKEN or GH_TOKEN for github.com, and from
GITLAB_TOKEN for gitlab.com.`,
		Args:               c.readArgs,
		Run:                c.execute,
		PersistentPostRunE: c.persistentPostRunE,
	}

	fs := analyzeCmd.Flags()
	fs.SortFlags = false // sort them as they are defined here

	fs.StringVar(&c.opts.Branch, "branch", "", "Branch to analyze (defaults to the repository's default branch)")
	fs.StringSliceVar(&c.opts.Controls, "controls", nil, "Run only the listed controls (comma-separated)")
	fs.StringVarP(&c.opts.Output, "output", "o", "", "Write the JSON report to this file instead of stdout")

	c.cmd = analyzeCmd

	return c.cmd
}

// readArgs is the Args of the command: one target, <host>/<path>, with or
// without an https:// or http:// scheme in any case, and a trailing slash or
// .git. Any other scheme is an error: plumber reads the target through the
// provider's API, so the scheme only names the host. The host is
// lowercased.
// It picks the analyzer of the host's provider, with the flags of the
// command: github.com (or www.github.com) is GitHub, gitlab.com is GitLab, and
// any other host is an error. It keeps the analyzer in c.analyzer.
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
	host = strings.TrimPrefix(strings.ToLower(host), "www.")
	a, err := c.newAnalyzer(host, path)
	if err != nil {
		return err
	}
	c.analyzer = a
	return nil
}

// analyzerFactory builds the analyzer of one provider for the repository at
// path on host, with the logger and the flags of c.
type analyzerFactory func(c *analyzeCommand, host, path string) (Analyzer, error)

// factories are the analyzer factories by host. analyze supports only these
// hosts.
var factories = map[string]analyzerFactory{
	"github.com": newGitHub,
	"gitlab.com": newGitLab,
}

// newAnalyzer is the factory: it returns the analyzer of the provider of
// host for path, or an error when no factory has host.
func (c *analyzeCommand) newAnalyzer(host, path string) (Analyzer, error) {
	factory, ok := factories[host]
	if !ok {
		return nil, fmt.Errorf("no analyzer for host %s (supported: %s)", host, strings.Join(slices.Sorted(maps.Keys(factories)), ", "))
	}
	return factory(c, host, path)
}

// newGitHub returns the GitHub analyzer of path; the host is github.com.
func newGitHub(c *analyzeCommand, _, path string) (Analyzer, error) {
	a, err := github.NewAnalyzer(c.log, path, c.opts.Branch, c.opts.Controls)
	if err != nil {
		return nil, err // never a nil *github.Analyzer in the interface
	}
	return a, nil
}

// newGitLab returns the GitLab analyzer of path on the instance host.
func newGitLab(c *analyzeCommand, host, path string) (Analyzer, error) {
	a, err := gitlab.NewAnalyzer(c.log, host, path, c.opts.Branch, c.opts.Controls)
	if err != nil {
		return nil, err // never a nil *gitlab.Analyzer in the interface
	}
	return a, nil
}

// persistentPostRunE returns the exit code of the run as an
// *output.PlumberError, or nil for a success.
func (c *analyzeCommand) persistentPostRunE(*cobra.Command, []string) error {
	if c.exitCode == output.Success {
		return nil
	}
	return &output.PlumberError{Code: c.exitCode}
}

// execute runs the analysis and prints it. It logs an error instead of
// returning it, and keeps the exit code it calls for.
func (c *analyzeCommand) execute(cmd *cobra.Command, _ []string) {
	if err := c.runAndPrint(cmd); err != nil {
		c.log.Error().Msg(err.Error())
		if c.exitCode == output.Success {
			c.exitCode = output.Failure
		}
	}
}

// runAndPrint runs the analyzer readArgs picked, prints the report and the
// number of findings, and sets the exit code when there are any.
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

// print writes the report to the file of --output, or to w without one.
func (c *analyzeCommand) print(w io.Writer, findings []finding.Finding) error {
	if c.opts.Output != "" {
		return jsonreport.WriteFile(c.opts.Output, findings)
	}
	return jsonreport.Write(w, findings)
}

// printStats logs the number of findings as a warning, when there are any:
// the run worked, but the process exits 1.
func (c *analyzeCommand) printStats(findings []finding.Finding) {
	if len(findings) > 0 {
		c.log.Warn().Msg(findingsMessage(len(findings)))
	}
}

// setExitCodeIfIssuesFound sets the exit code to output.IssuesFound when
// there are findings.
func (c *analyzeCommand) setExitCodeIfIssuesFound(findings []finding.Finding) {
	if len(findings) > 0 {
		c.exitCode = output.IssuesFound
	}
}

// findingsMessage says how many findings a run found.
func findingsMessage(n int) string {
	if n == 1 {
		return "found 1 finding"
	}
	return fmt.Sprintf("found %d findings", n)
}
