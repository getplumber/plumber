package gitlab

import (
	"context"
	"fmt"
	"path"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
	"github.com/getplumber/plumber/v1/internal/provider"
	"github.com/getplumber/plumber/v1/pkg/config"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

type Analyzer struct {
	settings *configgitlab.Gitlab
}

func New(settings *configgitlab.Gitlab) Analyzer {
	return Analyzer{settings: settings}
}

func (Analyzer) Name() string {
	return config.AnalyzerGitLab
}

func (Analyzer) Provider() string {
	return provider.GitLab
}

func (a Analyzer) Markers() []string {
	return []string{"/" + a.file()}
}

func (Analyzer) Flags() []analyzer.Flag {
	return []analyzer.Flag{{
		Name:        "ci-file",
		Key:         "gitlab.ci_file",
		Usage:       "With --offline, the GitLab CI `file` to read (default: " + ConfigPath + ")",
		OfflineOnly: "a remote run reads the CI file the GitLab project names",
	}}
}

func (a Analyzer) Controls() []policy.Control {
	return controls(a.settings)
}

func (a Analyzer) file() string {
	if a.settings.CIFile == "" {
		return ConfigPath
	}
	return strings.TrimPrefix(path.Clean("/"+a.settings.CIFile), "/")
}

func (a Analyzer) Run(ctx context.Context, in analyzer.Input, controls []policy.Control) ([]finding.Finding, error) {
	var p *model.Pipeline
	var vars map[string]model.Variable
	reads := map[string]analyzer.Read{
		variables.Name: func(ctx context.Context) (err error) {
			vars, err = readVariables(ctx, in)
			return err
		},
	}
	if !in.Offline() {
		reads[pipeline.Name] = func(ctx context.Context) (err error) {
			p, err = readPipeline(ctx, in)
			return err
		}
	}
	controls = analyzer.Fetch(ctx, in, a.Name(), controls, reads)
	if len(controls) == 0 {
		return []finding.Finding{}, nil
	}
	doc, err := a.load(in, p, vars)
	if err != nil {
		return nil, err
	}
	return analyzer.Evaluate(ctx, in, a.Name(), doc, controls)
}

func readPipeline(ctx context.Context, in analyzer.Input) (*model.Pipeline, error) {
	r, err := newReader(ctx, in)
	if err != nil {
		return nil, err
	}
	return r.readPipeline(ctx), nil
}

func readVariables(ctx context.Context, in analyzer.Input) (map[string]model.Variable, error) {
	r, err := newReader(ctx, in)
	if err != nil {
		return nil, err
	}
	return r.variables(ctx), nil
}

func (a Analyzer) load(in analyzer.Input, p *model.Pipeline, vars map[string]model.Variable) (*Document, error) {
	if p == nil {
		doc, unread, err := Load(in.Files, a.file())
		if unread > 0 {
			in.Log.Warn().Msgf("%s: offline, %s", a.Name(), unreadIncludes(unread, a.file()))
		}
		return doc, err
	}
	doc, err := read(in, a.Name(), p, vars)
	if err != nil {
		return nil, err
	}
	doc.Project = &p.Project
	return doc, nil
}

func read(in analyzer.Input, name string, p *model.Pipeline, vars map[string]model.Variable) (*Document, error) {
	if p.LintError != nil {
		doc, unread, err := Load(p.Files, p.ConfigPath)
		msg := fmt.Sprintf("%s: the resolved pipeline isn't read (%v), so the run reads %s and its include:local files", name, p.LintError, p.ConfigPath)
		if unread > 0 {
			msg += ", and " + unreadIncludes(unread, p.ConfigPath)
		}
		in.Log.Warn().Msg(msg)
		return doc, err
	}
	for _, inc := range p.Includes {
		if inc.Err != nil {
			in.Log.Warn().Msgf("%s: the %s include %s isn't read, so its jobs point at %s: %v", name, inc.Type, inc.Location, p.ConfigPath, inc.Err)
		}
	}
	return Resolve(p, vars)
}

func unreadIncludes(n int, file string) string {
	if n == 1 {
		return fmt.Sprintf("1 include of %s isn't in the repository and isn't read", file)
	}
	return fmt.Sprintf("%d includes of %s aren't in the repository and aren't read", n, file)
}
