// Package gitlab is the gitlab analyzer: it reads the resolved pipeline, its includes and the settings of the project.
package gitlab

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/attack"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/catalog"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/config"
	configgitlab "github.com/getplumber/plumber/v1/internal/config/gitlab"
	"github.com/getplumber/plumber/v1/internal/provider"
)

type Analyzer struct {
	settings     *configgitlab.Gitlab
	capabilities []config.Capability
}

func New(settings *configgitlab.Gitlab, capabilities []config.Capability) Analyzer {
	return Analyzer{settings: settings, capabilities: capabilities}
}

func (Analyzer) Name() string {
	return catalog.AnalyzerGitLab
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
		Key:         "gitlab.ci.file",
		Usage:       "With --offline, the GitLab CI `file` to read (default: " + ConfigPath + ")",
		OfflineOnly: "a remote run reads the CI file the GitLab project names",
	}}
}

func (a Analyzer) Controls() []check.Control {
	return controls(a.settings, a.capabilities)
}

func (a Analyzer) file() string {
	if a.settings.CI.File == "" {
		return ConfigPath
	}
	return strings.TrimPrefix(path.Clean("/"+a.settings.CI.File), "/")
}

func (Analyzer) PathChecks(offline bool) []string {
	if offline {
		return nil
	}
	return attack.Checks()
}

func (a Analyzer) Run(ctx context.Context, in analyzer.Input, controls []check.Control) (analyzer.Result, error) {
	var doc *document.Document
	var err error
	if in.Offline() {
		doc, err = a.local(in, controls)
	} else {
		doc, controls, err = a.remote(ctx, in, controls)
	}
	if err != nil {
		return analyzer.Result{}, err
	}
	if doc == nil {
		return analyzer.Result{}, nil
	}
	if unread := doc.CI.Plumber.Unread; unread != nil {
		controls = analyzer.DropUnread(in, a.Name(), controls, map[string]error{need.Pipeline.Name: errors.New(unread.String())}, reason)
		if check.AnyReads(controls, need.Pipeline) {
			in.Degraded.NotRead("the pipeline", unread.String())
		}
		doc.CI = &model.Config{}
	}
	doc.Environment = in.Environment
	return Judge(ctx, in, doc, controls)
}

func Judge(ctx context.Context, in analyzer.Input, doc *document.Document, controls []check.Control) (analyzer.Result, error) {
	findings, err := analyzer.Evaluate(ctx, in, doc, controls)
	return analyzer.Result{Findings: findings, Paths: attack.Finder(doc)}, err
}

func (a Analyzer) remote(ctx context.Context, in analyzer.Input, controls []check.Control) (*document.Document, []check.Control, error) {
	r, err := newReader(ctx, in)
	if err != nil {
		return nil, nil, err
	}
	var f fetched
	controls = analyzer.ReadNeeds(ctx, in, a.Name(), controls, r.needs(&f, a.settings), reason)
	if len(controls) == 0 {
		return nil, nil, nil
	}
	doc, err := f.document(in, a.Name())
	if err != nil {
		return nil, nil, err
	}
	if f.pipeline != nil {
		fillScripts(in, controls, f.pipeline.Files, doc)
	}
	return doc, controls, nil
}

func (a Analyzer) local(in analyzer.Input, controls []check.Control) (*document.Document, error) {
	doc, unread, err := Load(in.Files, a.file())
	if unread > 0 {
		in.Log.Warn().Msgf("%s: offline, %s", a.Name(), unreadIncludes(unread, a.file()))
	}
	if err != nil {
		return nil, err
	}
	doc.Project = document.OfflineProject(in.Environment)
	fillScripts(in, controls, in.Files, doc)
	return doc, nil
}

func read(in analyzer.Input, name string, p *model.Pipeline, vars map[string]model.Variable) (*document.Document, error) {
	if p.LintError != nil {
		doc, unread, err := Load(p.Files, p.ConfigPath)
		msg := fmt.Sprintf("%s: the resolved pipeline isn't read (%v), so the run reads %s and its include:local files", name, p.LintError, p.ConfigPath)
		if unread > 0 {
			msg += ", and " + unreadIncludes(unread, p.ConfigPath)
		}
		in.Log.Warn().Msg(msg)
		if !errors.Is(p.LintError, errInvalidPipeline) {
			in.Degraded.NotRead("the resolved pipeline", reason(p.LintError))
		}
		return doc, err
	}
	for _, inc := range p.Includes {
		if inc.Plumber.Err != nil {
			in.Log.Warn().Msgf("%s: the %s include %s isn't read, so its jobs point at %s: %v", name, inc.Type, inc.Location, p.ConfigPath, inc.Plumber.Err)
			in.Degraded.NotRead(fmt.Sprintf("the %s include %s", inc.Type, inc.Location), reason(inc.Plumber.Err))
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
