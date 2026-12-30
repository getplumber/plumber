package score

import (
	"bytes"
	"os"
	"path"
	"path/filepath"
	"slices"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github"
	githubmodel "github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab"
	gitlabmodel "github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/registry"
	"github.com/getplumber/plumber/v1/internal/env"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/report"
	"github.com/getplumber/plumber/v1/internal/workspace"
	"github.com/getplumber/plumber/v1/pkg/config"
)

type scoreCase struct {
	Letter              string            `yaml:"letter"`
	Why                 string            `yaml:"why"`
	Path                string            `yaml:"path"`
	Source              string            `yaml:"source"`
	Commit              string            `yaml:"commit"`
	Captured            string            `yaml:"captured"`
	Group               string            `yaml:"group"`
	Visibility          string            `yaml:"visibility"`
	DefaultBranch       string            `yaml:"default_branch"`
	Branches            []branch          `yaml:"branches"`
	Variables           []variable        `yaml:"variables"`
	SeparatedCaches     *bool             `yaml:"separated_caches"`
	EnvironmentsKnown   bool              `yaml:"environments_known"`
	Environments        []environment     `yaml:"environments"`
	WorkflowStatesKnown bool              `yaml:"workflow_states_known"`
	WorkflowStates      map[string]string `yaml:"workflow_states"`
	DefaultTokenWrite   string            `yaml:"default_token_write"`
	DefaultTokenSource  string            `yaml:"default_token_source"`
	Actions             map[string]action `yaml:"actions"`
	Advisories          []advisory        `yaml:"advisories"`
}

var (
	pathCodes = map[string][]string{
		"injected_text":         {"GH-WORKFLOW-RUN-1", "GH-WORKFLOW-RUN-2", "GL-CI-SCRIPT-1"},
		"untrusted_code":        {"GH-WORKFLOW-TRIGGERS-2", "GH-WORKFLOW-TRIGGERS-3", "GH-WORKFLOW-TRIGGERS-4", "GL-PROJECT-VARIABLES-1"},
		"poisoned_cache":        {"GH-WORKFLOW-TRIGGERS-1"},
		"poisoned_gitlab_cache": {"GL-CI-CACHE-1", "GL-PROJECT-CACHE-1"},
	}
	laterPaths = []string{"malicious_dependency", "vulnerable_dependency", "agent_on_their_code"}
)

type branch struct {
	Name      string `yaml:"name"`
	Protected bool   `yaml:"protected"`
}

type variable struct {
	Name        string `yaml:"name"`
	Type        string `yaml:"type"`
	Environment string `yaml:"environment"`
	Protected   bool   `yaml:"protected"`
	Masked      bool   `yaml:"masked"`
}

type environment struct {
	Name              string `yaml:"name"`
	Known             bool   `yaml:"known"`
	RequiredReviewers bool   `yaml:"required_reviewers"`
	Reviewers         int    `yaml:"reviewers"`
	PreventSelfReview bool   `yaml:"prevent_self_review"`
	BranchPolicy      bool   `yaml:"branch_policy"`
}

type action struct {
	RefKind           string         `yaml:"ref_kind"`
	RedirectedOwner   string         `yaml:"redirected_owner"`
	MutableRemoteExec map[string]any `yaml:"mutable_remote_exec"`
}

type advisory struct {
	Action   string   `yaml:"action"`
	ID       string   `yaml:"id"`
	Severity string   `yaml:"severity"`
	CWEs     []string `yaml:"cwes"`
}

func TestCases(t *testing.T) {
	t.Parallel()
	dirs, err := filepath.Glob("testdata/cases/*")
	require.NoError(t, err)
	require.NotEmpty(t, dirs)
	for _, dir := range dirs {
		t.Run(filepath.Base(dir), func(t *testing.T) {
			t.Parallel()
			c := readCase(t, dir)
			assert.Contains(t, []string{"A", "B", "C", "D", "E"}, c.Letter)
			assert.NotEmpty(t, c.Why)
			assert.NotEmpty(t, c.Source)
			assert.NotEmpty(t, c.Branches)
			assert.Empty(t, analyze(t, filepath.Join(dir, "repository")).Degraded)
		})
	}
}

func TestPaths(t *testing.T) {
	t.Parallel()
	dirs, err := filepath.Glob("testdata/cases/*")
	require.NoError(t, err)
	for _, dir := range dirs {
		t.Run(filepath.Base(dir), func(t *testing.T) {
			t.Parallel()
			c := readCase(t, dir)
			grades, ofKind := []string{"A"}, []string{"A"}
			for _, p := range slices.Concat(githubPaths(t, dir, c), gitlabPaths(t, dir, c)) {
				grades = append(grades, p.Grade)
				if slices.ContainsFunc(p.Steps, func(s finding.Step) bool { return slices.Contains(pathCodes[c.Path], s.Code) }) {
					ofKind = append(ofKind, p.Grade)
				}
			}
			worst := slices.Max(grades)
			switch {
			case pathCodes[c.Path] != nil:
				assert.Equal(t, c.Letter, worst)
				assert.Equal(t, c.Letter, slices.Max(ofKind))
			case c.Path != "":
				assert.Contains(t, laterPaths, c.Path)
				assert.Less(t, worst, c.Letter, "v1 finds this path now: move its kind to pathCodes")
			default:
				assert.Contains(t, "ABC", c.Letter, "a D or an E needs a path")
				assert.LessOrEqual(t, worst, c.Letter)
			}
		})
	}
}

func githubPaths(t *testing.T, dir string, c scoreCase) []finding.Path {
	t.Helper()
	repository := filepath.Join(dir, "repository")
	doc, err := github.Load(os.DirFS(repository))
	require.NoError(t, err)
	doc.Imports.Actions = append(importedActions(t, filepath.Join(dir, "imports")), checkouts(t)...)
	doc.Environments, doc.WorkflowStates = settings(c)
	in := analyzer.Input{Log: zerolog.Nop(), Degraded: &analyzer.Degraded{}}
	doc.Degraded = in.Degraded
	cfg := loadConfig(t, repository)
	got, err := github.Judge(t.Context(), in, doc, github.New(cfg.Github, cfg.Capabilities).Controls())
	require.NoError(t, err)
	assert.Empty(t, in.Degraded.List())
	return got.Paths
}

func importedActions(t *testing.T, dir string) []*githubmodel.Action {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*", "*", "action.yml"))
	require.NoError(t, err)
	var out []*githubmodel.Action
	for _, file := range files {
		data, err := os.ReadFile(file)
		require.NoError(t, err)
		name, err := filepath.Rel(dir, file)
		require.NoError(t, err)
		a, err := githubmodel.ParseAction(filepath.ToSlash(name), data)
		require.NoError(t, err)
		ref, ok := githubmodel.ActionReference(path.Dir(filepath.ToSlash(name)), githubmodel.Reference{})
		require.True(t, ok)
		a.Plumber.Reference = ref
		out = append(out, a)
	}
	return out
}

func gitlabPaths(t *testing.T, dir string, c scoreCase) []finding.Path {
	t.Helper()
	repository := filepath.Join(dir, "repository")
	doc, _, err := gitlab.Load(os.DirFS(repository), gitlab.ConfigPath)
	require.NoError(t, err)
	for _, v := range c.Variables {
		doc.Variables = append(doc.Variables, gitlabmodel.SettingsVariable(v))
	}
	if c.SeparatedCaches != nil {
		doc.CacheSettings = &gitlabmodel.CacheSettings{SeparatedCaches: *c.SeparatedCaches}
	}
	cfg := loadConfig(t, repository)
	got, err := gitlab.Judge(t.Context(), analyzer.Input{Log: zerolog.Nop()}, doc, gitlab.New(cfg.Gitlab, cfg.Capabilities).Controls())
	require.NoError(t, err)
	return got.Paths
}

func checkouts(t *testing.T) []*githubmodel.Action {
	t.Helper()
	data, err := os.ReadFile("testdata/checkout.yaml")
	require.NoError(t, err)
	var refuses map[string]bool
	require.NoError(t, yaml.Unmarshal(data, &refuses))
	var out []*githubmodel.Action
	for ref, refuse := range refuses {
		a := &githubmodel.Action{Plumber: githubmodel.File{Reference: githubmodel.Reference{Owner: "actions", Repo: "checkout", Ref: ref}}}
		if refuse {
			a.Inputs = map[string]githubmodel.Input{"allow-unsafe-pr-checkout": {}}
		}
		out = append(out, a)
	}
	return out
}

func settings(c scoreCase) ([]githubmodel.Environment, []githubmodel.WorkflowState) {
	var environments []githubmodel.Environment
	if c.EnvironmentsKnown {
		environments = []githubmodel.Environment{}
	}
	for _, e := range c.Environments {
		set := githubmodel.Environment{Name: e.Name}
		if e.RequiredReviewers {
			set.ProtectionRules = []githubmodel.ProtectionRule{{Type: "required_reviewers"}}
		}
		environments = append(environments, set)
	}
	var states []githubmodel.WorkflowState
	for file, state := range c.WorkflowStates {
		states = append(states, githubmodel.WorkflowState{Path: file, State: state})
	}
	return environments, states
}

func readCase(t *testing.T, dir string) scoreCase {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "case.yaml"))
	require.NoError(t, err)
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var c scoreCase
	require.NoError(t, dec.Decode(&c))
	return c
}

func analyze(t *testing.T, dir string) report.Report {
	t.Helper()
	ws, err := workspace.OpenDir(dir)
	require.NoError(t, err)
	p, err := analyzer.NewPlan(t.Context(), analyzer.Options{
		Log:       zerolog.Nop(),
		Analyzers: registry.Build(loadConfig(t, dir)),
		Workspace: ws,
	})
	require.NoError(t, err)
	r, err := p.Run(t.Context())
	require.NoError(t, err)
	require.NoError(t, p.Close())
	return r
}

func loadConfig(t *testing.T, dir string) *config.Config {
	t.Helper()
	file := filepath.Join(dir, ".plumber.yaml")
	if _, err := os.Stat(file); os.IsNotExist(err) {
		return config.Default()
	}
	cfg, _, err := env.New().Load(file)
	require.NoError(t, err)
	return cfg
}
