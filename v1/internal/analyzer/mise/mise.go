package mise

import (
	"context"
	"io/fs"
	"path"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
	"github.com/getplumber/plumber/v1/pkg/config"
)

type Analyzer struct{}

func (Analyzer) Name() string  { return "mise" }
func (Analyzer) Block() string { return "mise" }

func (Analyzer) Paths() []string {
	return []string{"**/mise.toml", "**/.mise.toml", "**/mise.*.toml", "**/.mise.*.toml", "**/mise.lock", "**/mise.*.lock", "**/.mise.lock"}
}

func (Analyzer) Controls(cfg *config.Config) []policy.Control {
	m := cfg.Mise
	return []policy.Control{
		policy.NewControl("mise", m, policy.Check{Name: "lockfile", Config: m.Lockfile}),
	}
}

func (Analyzer) Applies(analyzer.Input) bool { return true }

func isConfig(name string) bool {
	base := path.Base(name)
	return path.Ext(base) == ".toml" && (strings.HasPrefix(base, "mise.") || strings.HasPrefix(base, ".mise."))
}

func lockfileOf(name string) string {
	return strings.TrimSuffix(name, ".toml") + ".lock"
}

func (Analyzer) Run(_ context.Context, in analyzer.Input, _ []policy.Control) ([]finding.Finding, error) {
	var configs []string
	err := fs.WalkDir(in.Files, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules") {
			return fs.SkipDir
		}
		if !d.IsDir() && isConfig(p) {
			configs = append(configs, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	var out []finding.Finding
	if len(configs) == 0 && in.Config.Mise.Required {
		issue, _ := config.LookupIssue("ISSUE-1010")
		out = append(out, finding.Finding{Code: issue.Code, Control: "mise", Severity: issue.Severity, Message: "no mise config"})
	}
	for _, c := range configs {
		data, err := fs.ReadFile(in.Files, c)
		if err != nil {
			return nil, err
		}
		if !strings.Contains(string(data), "[tools]") || analyzer.Exists(in.Files, lockfileOf(strings.TrimPrefix(c, "."))) || analyzer.Exists(in.Files, lockfileOf(c)) {
			continue
		}
		issue, _ := config.LookupIssue("ISSUE-1001")
		out = append(out, finding.Finding{Code: issue.Code, Control: "mise", Severity: issue.Severity, File: c, Message: "tools are declared and " + path.Base(lockfileOf(c)) + " isn't committed"})
	}
	return out, nil
}
