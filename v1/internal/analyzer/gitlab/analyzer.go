package gitlab

import (
	"context"
	"fmt"
	"io/fs"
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
	settings     *configgitlab.Gitlab
	capabilities []config.Capability
}

func New(settings *configgitlab.Gitlab, capabilities []config.Capability) Analyzer {
	return Analyzer{settings: settings, capabilities: capabilities}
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
	if in.Offline() {
		doc, err := a.local(in)
		if err != nil {
			return nil, err
		}
		return analyzer.Evaluate(ctx, in, a.Name(), doc, a.runners(in, "", in.Files).judge(controls, doc.CI))
	}
	r, err := newReader(ctx, in)
	if err != nil {
		return nil, err
	}
	var p *model.Pipeline
	var vars map[string]model.Variable
	var proj *model.Project
	probe := runs(controls, collidingRefs)
	controls = analyzer.Fetch(ctx, in, a.Name(), controls, map[string]analyzer.Read{
		pipeline.Name: func(ctx context.Context) error {
			p = r.readPipeline(ctx)
			if probe {
				r.collisions(ctx, p.Includes)
			}
			return nil
		},
		variables.Name: func(ctx context.Context) error {
			vars = r.variables(ctx)
			return nil
		},
		project.Name: func(context.Context) error {
			proj = new(r.describe())
			return nil
		},
	})
	if len(controls) == 0 {
		return []finding.Finding{}, nil
	}
	doc, err := read(in, a.Name(), p, vars)
	if err != nil {
		return nil, err
	}
	doc.Project = proj
	return analyzer.Evaluate(ctx, in, a.Name(), doc, a.runners(in, r.s.Host, p.Files).judge(controls, doc.CI))
}

func (a Analyzer) runners(in analyzer.Input, host string, files fs.FS) runners {
	return runners{log: in.Log, settings: a.settings.Pipeline.AuthorizedRunners, declared: a.capabilities, host: strings.ToLower(host), files: files}
}

func (a Analyzer) local(in analyzer.Input) (*Document, error) {
	doc, unread, err := Load(in.Files, a.file())
	if unread > 0 {
		in.Log.Warn().Msgf("%s: offline, %s", a.Name(), unreadIncludes(unread, a.file()))
	}
	return doc, err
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
