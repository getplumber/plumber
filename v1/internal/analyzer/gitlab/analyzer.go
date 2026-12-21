package gitlab

import (
	"context"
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
	controls = need.Fetch(ctx, in.Log, controls, r.needs(&f))
	if len(controls) == 0 {
		return nil, nil, nil
	}
	doc, err := f.document(in, a.Name())
	if err != nil {
		return nil, nil, err
	}
	doc.Host = r.s.Host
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
	if a.settings.Pipeline.AuthorizedRunners.ForbidGithubOrGitlabHostedRunners && runs(controls, "authorized_runners") {
		in.Log.Warn().Msgf("%s: offline, the GitLab host isn't known, so forbid_github_or_gitlab_hosted_runners doesn't flag the GitLab.com hosted runners", a.Name())
	}
	if slices.ContainsFunc(check.Needs(controls...), func(n check.Need) bool { return n.Name == need.Scripts.Name }) {
		doc.Scripts = readScripts(in.Log, in.Files, doc.CI)
	}
	return doc, nil
}

func runs(controls []check.Control, name string) bool {
	return slices.ContainsFunc(controls, func(c check.Control) bool {
		return slices.ContainsFunc(c.Checks, func(ck check.Check) bool { return ck.Name == name })
	})
}

func read(in analyzer.Input, name string, p *model.Pipeline, vars map[string]model.Variable) (*document.Document, error) {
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
