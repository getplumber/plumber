package ci

import (
	"cmp"
	"context"
	"fmt"
	"path"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/ci/model"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
	"github.com/getplumber/plumber/v1/internal/provider"
	providergitlab "github.com/getplumber/plumber/v1/internal/provider/gitlab"
	"github.com/getplumber/plumber/v1/pkg/config"
)

type Analyzer struct {
	File string
}

type pipelineReader interface {
	Pipeline(ctx context.Context) (*providergitlab.Pipeline, error)
}

func (Analyzer) Name() string {
	return config.AnalyzerGitLabCI
}

func (Analyzer) Block() string {
	return "gitlab"
}

func (Analyzer) Paths() []string {
	return nil
}

func (Analyzer) Controls(cfg *config.Config) []policy.Control {
	return controls(cfg.Gitlab)
}

func (a Analyzer) Applies(in analyzer.Input) bool {
	if in.Offline() {
		return analyzer.Exists(in.Files, a.file())
	}
	return in.On(provider.GitLab)
}

func (a Analyzer) file() string {
	if a.File == "" {
		return ConfigPath
	}
	return strings.TrimPrefix(path.Clean("/"+a.File), "/")
}

func (a Analyzer) Run(ctx context.Context, in analyzer.Input, controls []policy.Control) ([]finding.Finding, error) {
	doc, err := a.load(ctx, in)
	if err != nil {
		return nil, err
	}
	found, err := analyzer.Evaluate(ctx, in, a.Name(), doc, "", controls)
	if err != nil {
		return nil, err
	}
	jobs := map[string]model.Job{}
	for _, j := range doc.CI.Jobs {
		jobs[j.Name] = j
	}
	for i, f := range found {
		if j, ok := jobs[f.Job]; ok {
			found[i].File = cmp.Or(fileOf(j, doc.CI.Default, f.Line), f.File)
		}
	}
	return found, nil
}

func fileOf(j model.Job, dflt *model.Image, line int) string {
	for _, img := range []*model.Image{j.Image, dflt} {
		if img != nil && img.Line == line && img.File != "" {
			return img.File
		}
	}
	return j.File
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
	if p.LintError != nil {
		doc, unread, err := Load(p.Files, p.ConfigPath)
		msg := fmt.Sprintf("%s: the resolved pipeline isn't read (%v), so the run reads %s and its include:local files", a.Name(), p.LintError, p.ConfigPath)
		if unread > 0 {
			msg += ", and " + unreadIncludes(unread, p.ConfigPath)
		}
		in.Log.Warn().Msg(msg)
		return doc, err
	}
	for _, inc := range p.Includes {
		if inc.Err != nil {
			in.Log.Warn().Msgf("%s: the %s include %s isn't read, so its jobs point at %s: %v", a.Name(), inc.Type, inc.Location, p.ConfigPath, inc.Err)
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
