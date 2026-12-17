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

type pipelineReader interface {
	Pipeline(ctx context.Context) (*model.Pipeline, error)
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

func (Analyzer) Paths() []string {
	return nil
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
	doc, err := a.load(ctx, in)
	if err != nil {
		return nil, err
	}
	return analyzer.Evaluate(ctx, in, a.Name(), doc, controls)
}

func (a Analyzer) load(ctx context.Context, in analyzer.Input) (*Document, error) {
	if in.Offline() {
		doc, unread, err := Load(in.Files, a.file())
		if unread > 0 {
			in.Log.Warn().Msgf("%s: offline, %s", a.Name(), unreadIncludes(unread, a.file()))
		}
		return doc, err
	}
	r, ok := in.Provider.(pipelineReader)
	if !ok {
		return nil, fmt.Errorf("%s gives no resolved pipeline", in.Provider.Name())
	}
	p, err := r.Pipeline(ctx)
	if err != nil {
		return nil, err
	}
	doc, err := read(in, a.Name(), p)
	if err != nil {
		return nil, err
	}
	doc.Project = &p.Project
	return doc, nil
}

func read(in analyzer.Input, name string, p *model.Pipeline) (*Document, error) {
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
	return Resolve(p)
}

func unreadIncludes(n int, file string) string {
	if n == 1 {
		return fmt.Sprintf("1 include of %s isn't in the repository and isn't read", file)
	}
	return fmt.Sprintf("%d includes of %s aren't in the repository and aren't read", n, file)
}
