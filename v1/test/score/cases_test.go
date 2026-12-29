package score

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/registry"
	"github.com/getplumber/plumber/v1/internal/env"
	"github.com/getplumber/plumber/v1/internal/report"
	"github.com/getplumber/plumber/v1/internal/workspace"
	"github.com/getplumber/plumber/v1/pkg/config"
)

type scoreCase struct {
	Letter              string            `yaml:"letter"`
	Why                 string            `yaml:"why"`
	Source              string            `yaml:"source"`
	Commit              string            `yaml:"commit"`
	Captured            string            `yaml:"captured"`
	Group               string            `yaml:"group"`
	Visibility          string            `yaml:"visibility"`
	DefaultBranch       string            `yaml:"default_branch"`
	Branches            []branch          `yaml:"branches"`
	Variables           []variable        `yaml:"variables"`
	EnvironmentsKnown   bool              `yaml:"environments_known"`
	Environments        []environment     `yaml:"environments"`
	WorkflowStatesKnown bool              `yaml:"workflow_states_known"`
	WorkflowStates      map[string]string `yaml:"workflow_states"`
	DefaultTokenWrite   string            `yaml:"default_token_write"`
	DefaultTokenSource  string            `yaml:"default_token_source"`
	Actions             map[string]action `yaml:"actions"`
	Advisories          []advisory        `yaml:"advisories"`
}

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
	path := filepath.Join(dir, ".plumber.yaml")
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return config.Default()
	}
	cfg, _, err := env.New().Load(path)
	require.NoError(t, err)
	return cfg
}
