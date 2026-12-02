package control

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"

	"github.com/getplumber/plumber/configuration"
	"github.com/getplumber/plumber/gitlab"
	"github.com/getplumber/plumber/internal/ir"
	"github.com/getplumber/plumber/packagemanager/mise"
)

// writeMiseFiles writes files (repository path -> content) under root.
func writeMiseFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// readErrorPaths returns the files a *mise.ReadError names, nil for any
// other error.
func readErrorPaths(err error) []string {
	readErr, ok := errors.AsType[*mise.ReadError](err)
	if !ok {
		return nil
	}
	var out []string
	for _, f := range readErr.Files {
		out = append(out, f.Path)
	}
	return out
}

func miseLockfileOn() *configuration.MiseConfig {
	return &configuration.MiseConfig{Lockfile: &configuration.MiseLockfileCheckConfig{}}
}

// TestRunRegoEngine_Mise drives the GitLab engine entry point over a local
// checkout: an unreadable mise file stops the run, and a checkout that is
// not the analyzed ref is never read.
func TestRunRegoEngine_Mise(t *testing.T) {
	cases := []struct {
		name        string
		files       map[string]string
		branch      string
		wantErr     []string
		wantScanned bool
	}{
		{
			name:    "an unreadable mise file stops the run",
			files:   map[string]string{"mise.toml": "[tools"},
			wantErr: []string{"mise.toml"},
		},
		{
			name:        "a readable checkout is scanned",
			files:       map[string]string{"mise.toml": "[tools]\nnode = \"24\"\n"},
			wantScanned: true,
		},
		{
			name:   "a checkout at another ref than --branch is not read",
			files:  map[string]string{"mise.toml": "[tools"},
			branch: "feature",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeMiseFiles(t, root, tc.files)
			conf := &configuration.Configuration{
				ProjectPath:    "grp/app",
				Branch:         tc.branch,
				IsLocalProject: true,
				GitRepoRoot:    root,
				PlumberConfig:  &configuration.PlumberConfig{Version: "2.0", GitLab: &configuration.ProviderConfig{}, Mise: miseLockfileOn()},
			}
			result := &AnalysisResult{CiValid: true}
			findings, err := runRegoEngine(logrus.NewEntry(logrus.New()), conf, &gitlab.Project{DefaultBranch: "main"}, nil, nil, nil, nil, nil, nil, result)
			if got := readErrorPaths(err); !reflect.DeepEqual(got, tc.wantErr) {
				t.Fatalf("unreadable files = %v (err %v), want %v", got, err, tc.wantErr)
			}
			if tc.wantErr != nil {
				if findings != nil {
					t.Errorf("findings = %v, want none when the run stops", findings)
				}
				return
			}
			if got := result.Pipeline.MiseOrNil() != nil; got != tc.wantScanned {
				t.Errorf("scanned = %v, want %v", got, tc.wantScanned)
			}
		})
	}
}

// TestRunGitHubAnalysis_Mise drives a local GitHub run: an unreadable mise
// file stops it with no result, and a readable config reaches the
// policies.
func TestRunGitHubAnalysis_Mise(t *testing.T) {
	cases := []struct {
		name     string
		files    map[string]string
		wantErr  []string
		wantCode string
	}{
		{
			name:    "an unreadable mise file stops the run",
			files:   map[string]string{"mise.toml": "[tools", "svc/mise.lock": "[tools", "svc/mise.toml": "[tools]\nnode = \"24\"\n"},
			wantErr: []string{"mise.toml", "svc/mise.lock"},
		},
		{
			name:     "a config without its lockfile reaches the policies",
			files:    map[string]string{"mise.toml": "[tools]\nnode = \"24\"\n"},
			wantCode: "ISSUE-1001",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := writeMinimalGitHubWorkflowRow62(t)
			writeMiseFiles(t, root, tc.files)
			conf := &configuration.Configuration{
				ProjectPath:   "owner/repo",
				Branch:        "main",
				GitRepoRoot:   root,
				PlumberConfig: &configuration.PlumberConfig{Version: "2.0", GitHub: &configuration.ProviderConfig{}, Mise: miseLockfileOn()},
			}
			result, err := RunGitHubAnalysis(conf)
			if got := readErrorPaths(err); !reflect.DeepEqual(got, tc.wantErr) {
				t.Fatalf("unreadable files = %v (err %v), want %v", got, err, tc.wantErr)
			}
			if tc.wantErr != nil {
				if result != nil {
					t.Errorf("result = %+v, want nil when the run stops", result)
				}
				return
			}
			found := false
			for _, f := range result.Findings {
				if f.Code == tc.wantCode && f.File == "mise.toml" {
					found = true
				}
			}
			if !found {
				t.Errorf("findings = %v, want %s on mise.toml", result.Findings, tc.wantCode)
			}
		})
	}
}

// TestReEvaluateForConfig_Mise is the per-policy side of platform mode: a
// policy is evaluated over the scan the run already made. A policy that
// turns mise on over a run whose mise files were never read must report
// mise-en-place not evaluated, never a pass; one whose data was read is
// judged on it.
func TestReEvaluateForConfig_Mise(t *testing.T) {
	scanned := &ir.MiseScan{Configs: []ir.MiseConfig{{
		Path:     "mise.toml",
		Lockfile: ir.MiseLockfile{Path: "mise.lock"},
		Tools:    []ir.MiseTool{{Name: "node", Request: "24"}},
	}}}
	cases := []struct {
		name       string
		provider   string
		scan       *ir.MiseScan
		policy     *configuration.MiseConfig
		wantReason string
		wantCode   string
	}{
		{
			name:       "GitLab: mise files never read, the policy turns mise on",
			provider:   configuration.ProviderGitLab,
			policy:     miseLockfileOn(),
			wantReason: ReasonLaneNotCollected,
		},
		{
			name:       "GitHub: mise files never read, the policy turns mise on",
			provider:   configuration.ProviderGitHub,
			policy:     miseLockfileOn(),
			wantReason: ReasonLaneNotCollected,
		},
		{
			name:     "GitLab: the scan was read, the policy is judged on it",
			provider: configuration.ProviderGitLab,
			scan:     scanned,
			policy:   miseLockfileOn(),
			wantCode: "ISSUE-1001",
		},
		{
			name:       "the policy's mise block turns no check on",
			provider:   configuration.ProviderGitHub,
			scan:       scanned,
			policy:     &configuration.MiseConfig{},
			wantReason: ReasonConfigRequired,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pipeline := &ir.NormalizedPipeline{Provider: ir.Provider(tc.provider), ProjectPath: "grp/app", Mise: tc.scan}
			result := &AnalysisResult{CiValid: true}
			policy := &configuration.PlumberConfig{Version: "2.0", Mise: tc.policy}
			if tc.provider == configuration.ProviderGitLab {
				result.Pipeline = pipeline
				policy.GitLab = &configuration.ProviderConfig{}
			} else {
				result.GitHubPipeline = pipeline
				policy.GitHub = &configuration.ProviderConfig{}
			}
			conf := &configuration.Configuration{PlumberConfig: &configuration.PlumberConfig{Version: "2.0"}}
			scoped, _, ok := ReEvaluateForConfig(result, conf, tc.provider, policy)
			if !ok {
				t.Fatal("a result carrying a pipeline must be re-evaluable")
			}
			if got := scoped.NotEvaluable[controlMiseEnPlace]; got != tc.wantReason {
				t.Errorf("mise-en-place not evaluable = %q, want %q", got, tc.wantReason)
			}
			var codes []string
			for _, f := range scoped.Findings {
				if strings.HasPrefix(f.Code, "ISSUE-10") {
					codes = append(codes, f.Code)
				}
			}
			var want []string
			if tc.wantCode != "" {
				want = []string{tc.wantCode}
			}
			if !reflect.DeepEqual(codes, want) {
				t.Errorf("mise findings = %v, want %v", codes, want)
			}
		})
	}
}
