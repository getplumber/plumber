package gitlab

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/finding"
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

func (a Analyzer) Controls() []check.Control {
	return controls(a.settings, a.capabilities)
}

func (a Analyzer) file() string {
	if a.settings.CIFile == "" {
		return ConfigPath
	}
	return strings.TrimPrefix(path.Clean("/"+a.settings.CIFile), "/")
}

func (a Analyzer) Run(ctx context.Context, in analyzer.Input, controls []check.Control) ([]finding.Finding, error) {
	var doc *document.Document
	var err error
	if in.Offline() {
		doc, err = a.local(in, controls)
	} else {
		doc, controls, err = a.remote(ctx, in, controls)
	}
	if err != nil {
		return nil, err
	}
	if doc == nil {
		return []finding.Finding{}, nil
	}
	doc.Environment = in.Environment
	return analyzer.Evaluate(ctx, in, doc, controls)
}

func (a Analyzer) remote(ctx context.Context, in analyzer.Input, controls []check.Control) (*document.Document, []check.Control, error) {
	r, err := newReader(ctx, in)
	if err != nil {
		return nil, nil, err
	}
	var f fetched
	controls = need.Fetch(ctx, in.Log, controls, r.needs(&f, a.settings), func(check string, err error) {
		in.Degraded.NotRun(a.Name()+"."+check, reason(err))
	})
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
	for _, c := range controls {
		for _, ck := range c.Checks {
			if ck.OfflineNotice != "" && (len(ck.OfflineUnless) == 0 || slices.ContainsFunc(ck.OfflineUnless, func(v string) bool { return in.Environment[v] == "" })) {
				in.Log.Warn().Msgf("%s: offline, %s", a.Name(), ck.OfflineNotice)
			}
		}
	}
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
		if inc.Err != nil {
			in.Log.Warn().Msgf("%s: the %s include %s isn't read, so its jobs point at %s: %v", name, inc.Type, inc.Location, p.ConfigPath, inc.Err)
			in.Degraded.NotRead(fmt.Sprintf("the %s include %s", inc.Type, inc.Location), reason(inc.Err))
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
