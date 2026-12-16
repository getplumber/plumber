package analyze

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/rs/zerolog"
	"github.com/spf13/cobra"

	"github.com/getplumber/plumber/v1/internal/analyze"
	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/cli/analyze/target"
	"github.com/getplumber/plumber/v1/internal/cli/flag"
	"github.com/getplumber/plumber/v1/internal/env"
	"github.com/getplumber/plumber/v1/internal/git"
	"github.com/getplumber/plumber/v1/internal/output"
	jsonreport "github.com/getplumber/plumber/v1/internal/output/json"
	"github.com/getplumber/plumber/v1/internal/provider"
	githubprovider "github.com/getplumber/plumber/v1/internal/provider/github"
	gitlabprovider "github.com/getplumber/plumber/v1/internal/provider/gitlab"
)

type options struct {
	env.LoaderOptions

	Provider     string
	Ref          string
	Static       bool
	Controls     []string
	SkipControls []string
	Output       string
}

func NewCmd(log *zerolog.Logger) *cobra.Command {
	var opts options
	e := env.New()
	cmd := &cobra.Command{
		Use:   "analyze [target]",
		Short: "PROTOTYPE: analyze a repository with every analyzer that applies",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return run(cmd, *log, e, opts, args)
		},
	}
	f := cmd.Flags()
	f.SortFlags = false
	f.StringVar(&opts.Provider, "provider", "", "github or gitlab (default: from the target's host)")
	f.StringVar(&opts.Ref, "ref", "", "Branch, tag or commit SHA to analyze")
	f.BoolVar(&opts.Static, "static", false, "Read the files of the working directory, offline, with no provider")
	flag.AddConfig(f, &opts.Config)
	f.StringSliceVar(&opts.Controls, "controls", nil, "Run only these controls: container, or github.container")
	f.StringSliceVar(&opts.SkipControls, "skip-controls", nil, "Run every control but these")
	f.StringVarP(&opts.Output, "output", "o", "", "Write the JSON report to this file instead of stdout")
	return cmd
}

func run(cmd *cobra.Command, log zerolog.Logger, e *env.Env, opts options, args []string) error {
	cfg, _, err := e.Load(opts.LoaderOptions)
	if err != nil {
		return err
	}
	if len(opts.Controls) > 0 && len(opts.SkipControls) > 0 {
		return errors.New("--controls and --skip-controls can't be used together")
	}
	in := analyzer.Input{Log: log, Config: cfg}
	if opts.Static {
		in.Files, err = offlineFiles(opts, args)
	} else {
		in.Provider, err = remoteProvider(log, opts, args)
		if err == nil {
			in.Files, err = in.Provider.Files(cmd.Context())
		}
	}
	if err != nil {
		return err
	}
	res, err := analyze.Run(cmd.Context(), in, opts.Controls, opts.SkipControls)
	if err != nil {
		return err
	}
	src := "offline, no provider"
	if in.Provider != nil {
		src = in.Provider.Name() + " " + in.Provider.String()
	}
	log.Info().Str("source", src).Strs("ran", res.Ran).Strs("not_applicable", res.Skipped).Msg("analyzers")
	if t, ok := in.Files.(interface{ Fetched() []string }); ok {
		log.Info().Strs("files", t.Fetched()).Msg("fetched through the API")
	}
	if opts.Output != "" {
		err = jsonreport.WriteFile(opts.Output, res.Findings)
	} else {
		err = jsonreport.Write(cmd.OutOrStdout(), res.Findings)
	}
	if err != nil {
		return err
	}
	if len(res.Findings) > 0 {
		log.Warn().Msgf("found %d findings", len(res.Findings))
		return &output.PlumberError{Code: output.IssuesFound}
	}
	return nil
}

func offlineFiles(opts options, args []string) (fs.FS, error) {
	switch {
	case len(args) > 0:
		return nil, errors.New("--static reads the working directory: drop the target")
	case opts.Ref != "":
		return nil, errors.New("--static reads the files on disk: drop --ref")
	case opts.Provider != "":
		return nil, errors.New("--static runs with no provider: drop --provider")
	}
	dir, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	if repo, err := git.Open(dir); err == nil {
		dir = repo.Root()
	}
	return os.DirFS(dir), nil
}

func remoteProvider(log zerolog.Logger, opts options, args []string) (provider.Provider, error) {
	defaultHost := "github.com"
	if opts.Provider == "gitlab" {
		defaultHost = "gitlab.com"
	}
	t, ref, err := target.Resolve(args, opts.Ref, defaultHost)
	if err != nil {
		return nil, err
	}
	name, err := lookup(opts.Provider, t.Host)
	if err != nil {
		return nil, err
	}
	if err := target.CheckHost(name, t.Host); err != nil {
		return nil, err
	}
	if name == "gitlab" {
		return gitlabprovider.NewClient(log, t.Host, t.Path, ref), nil
	}
	owner, repo, ok := strings.Cut(t.Path, "/")
	if !ok || strings.Contains(repo, "/") {
		return nil, fmt.Errorf("a GitHub target is owner/repo (got %q)", t.Path)
	}
	return githubprovider.NewClient(log, t.Host, owner, repo, ref), nil
}

func lookup(flagValue, host string) (string, error) {
	switch {
	case flagValue == "github" || flagValue == "gitlab":
		return flagValue, nil
	case flagValue != "":
		return "", fmt.Errorf("--provider is github or gitlab (got %q)", flagValue)
	case host == "github.com" || strings.HasSuffix(host, ".ghe.com"):
		return "github", nil
	case host == "gitlab.com":
		return "gitlab", nil
	case strings.Contains(host, "github"):
		return "github", nil
	case strings.Contains(host, "gitlab"):
		return "gitlab", nil
	}
	return "", fmt.Errorf("can't tell the provider of %s: give --provider github or --provider gitlab", host)
}
