package analyzer

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
	"github.com/getplumber/plumber/v1/pkg/config"
	"github.com/getplumber/plumber/v1/pkg/config/control"
)

type forge string

func (f forge) Name() string                                 { return string(f) }
func (forge) Files(context.Context, []string) (fs.FS, error) { return fstest.MapFS{}, nil }
func (forge) Close() error                                   { return nil }

type fake struct {
	name, block string
	paths       []string
	controls    []policy.Control
	applies     bool
	findings    []finding.Finding
	err         error
	ran         *[]string
}

func (f fake) Name() string                             { return f.name }
func (f fake) Block() string                            { return f.block }
func (f fake) Paths() []string                          { return f.paths }
func (f fake) Controls(*config.Config) []policy.Control { return f.controls }
func (f fake) Applies(Input) bool                       { return f.applies }

func (f fake) Run(_ context.Context, _ Input, controls []policy.Control) ([]finding.Finding, error) {
	if f.ran != nil {
		for _, c := range controls {
			*f.ran = append(*f.ran, f.block+"."+c.Name)
		}
	}
	return f.findings, f.err
}

var on = control.Toggle{Enabled: true}

func ctl(name string, checks int) policy.Control {
	c := policy.Control{Name: name}
	for range checks {
		c.Checks = append(c.Checks, policy.Check{Name: "check", Config: on})
	}
	return c
}

func TestInput(t *testing.T) {
	t.Parallel()
	assert.True(t, Input{}.Offline())
	assert.False(t, Input{}.On("github"))
	in := Input{Provider: forge("github")}
	assert.False(t, in.Offline())
	assert.True(t, in.On("github"))
	assert.False(t, in.On("gitlab"))
}

func TestFound(t *testing.T) {
	t.Parallel()
	fsys := fstest.MapFS{"mise.local.toml": {}, ".config/mise/conf.d/a.toml": {}}
	tests := []struct {
		name     string
		patterns []string
		want     bool
	}{
		{name: "glob", patterns: []string{"/x.toml", "mise.*.toml"}, want: true},
		{name: "directory", patterns: []string{"/.config/mise/"}, want: true},
		{name: "missing directory", patterns: []string{"/mise-tasks/"}},
		{name: "bad pattern", patterns: []string{"["}},
		{name: "no pattern"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, Found(fsys, tt.patterns...))
		})
	}
}

func TestExists(t *testing.T) {
	t.Parallel()
	fsys := fstest.MapFS{"a/b.yml": {}}
	assert.True(t, Exists(fsys, "x", "a"))
	assert.True(t, Exists(fsys, "a/b.yml"))
	assert.False(t, Exists(fsys, "x", "a/c"))
	assert.False(t, Exists(fsys))
}

type problems []string

func (p problems) Problems() []string { return p }

func TestEvaluate(t *testing.T) {
	t.Parallel()
	type want struct {
		logs string
	}
	tests := []struct {
		name string
		in   Input
		doc  problems
		want want
	}{
		{
			name: "offline, with problems",
			doc:  problems{"a.yml: x"},
			want: want{logs: `{"level":"warn","message":"a.yml: x"}` + "\n" +
				`{"level":"info","message":"github-actions: offline, imports aren't read"}` + "\n"},
		},
		{name: "remote, clean", in: Input{Provider: forge("github")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			tt.in.Log = zerolog.New(&logs)
			_, err := Evaluate(t.Context(), tt.in, "github-actions", tt.doc, "imports aren't read", nil)
			require.EqualError(t, err, "no control to run")
			assert.Equal(t, tt.want.logs, logs.String())
		})
	}
}

func analyzers(ran *[]string) []Analyzer {
	return []Analyzer{
		fake{name: "github-actions", block: "github", paths: []string{"/w/*"}, applies: true, ran: ran,
			controls: []policy.Control{ctl("container", 1), ctl("workflow", 0)},
			findings: []finding.Finding{{Code: "ISSUE-102", File: "b"}}},
		fake{name: "gitlab-ci", block: "gitlab", paths: []string{"/ci"}, ran: ran,
			controls: []policy.Control{ctl("container", 1)}},
		fake{name: "mise", block: "mise", paths: []string{"/w/*", "mise.toml"}, applies: true, ran: ran,
			controls: []policy.Control{ctl("mise", 1)},
			findings: []finding.Finding{{Code: "ISSUE-1001", File: "a"}}},
	}
}

func TestNewPlan(t *testing.T) {
	t.Parallel()
	type want struct {
		error     string
		analyzers []string
		paths     []string
		ran       []string
	}
	tests := []struct {
		name       string
		only, skip []string
		want       want
	}{
		{
			name: "every applicable analyzer with a control on",
			want: want{
				analyzers: []string{"github-actions", "mise"},
				paths:     []string{"/w/*", "mise.toml"},
				ran:       []string{"github.container", "mise.mise"},
			},
		},
		{
			name: "a control alone",
			only: []string{"container"},
			want: want{analyzers: []string{"github-actions"}, paths: []string{"/w/*"}, ran: []string{"github.container"}},
		},
		{
			name: "a control after its block",
			only: []string{"mise.mise"},
			want: want{analyzers: []string{"mise"}, paths: []string{"/w/*", "mise.toml"}, ran: []string{"mise.mise"}},
		},
		{
			name: "a skipped control",
			skip: []string{"github.container"},
			want: want{analyzers: []string{"mise"}, paths: []string{"/w/*", "mise.toml"}, ran: []string{"mise.mise"}},
		},
		{
			name: "a skipped control of an analyzer that doesn't run",
			skip: []string{"gitlab.container", "mise"},
			want: want{analyzers: []string{"github-actions"}, paths: []string{"/w/*"}, ran: []string{"github.container"}},
		},
		{
			name: "unknown names",
			only: []string{"bogus", "github.bogus", "bogus"},
			want: want{error: "unknown control names: bogus, github.bogus (valid: container, github.container, github.workflow, gitlab.container, mise, mise.mise, workflow)"},
		},
		{
			name: "a control of an analyzer that doesn't run",
			only: []string{"gitlab.container"},
			want: want{error: "controls that no analyzer of this run has: gitlab.container"},
		},
		{
			name: "a control turned off",
			only: []string{"workflow", "container"},
			want: want{error: "controls turned off in the configuration: workflow"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var ran []string
			p, err := NewPlan(analyzers(&ran), Input{}, config.Default(), tt.only, tt.skip)
			if tt.want.error != "" {
				require.EqualError(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.analyzers, p.Analyzers())
			assert.Equal(t, tt.want.paths, p.Paths())
			_, err = p.Run(t.Context(), Input{Log: zerolog.Nop()})
			require.NoError(t, err)
			assert.Equal(t, tt.want.ran, ran)
		})
	}
}

func TestPlanRun(t *testing.T) {
	t.Parallel()
	p, err := NewPlan(analyzers(nil), Input{}, config.Default(), nil, nil)
	require.NoError(t, err)
	got, err := p.Run(t.Context(), Input{})
	require.NoError(t, err)
	assert.Equal(t, []finding.Finding{
		{Code: "ISSUE-1001", Analyzer: "mise", File: "a"},
		{Code: "ISSUE-102", Analyzer: "github-actions", File: "b"},
	}, got)
}

func TestPlanRunFails(t *testing.T) {
	t.Parallel()
	broken := fake{name: "github-actions", block: "github", applies: true, controls: []policy.Control{ctl("container", 1)}, err: errors.New("boom")}
	p, err := NewPlan([]Analyzer{broken}, Input{}, config.Default(), nil, nil)
	require.NoError(t, err)
	_, err = p.Run(t.Context(), Input{})
	require.EqualError(t, err, "github-actions: boom")
}

func TestEmptyPlan(t *testing.T) {
	t.Parallel()
	p, err := NewPlan(analyzers(nil), Input{}, config.Default(), nil, []string{"container", "mise"})
	require.NoError(t, err)
	assert.True(t, p.Empty())
	assert.Empty(t, p.Analyzers())
	got, err := p.Run(t.Context(), Input{})
	require.NoError(t, err)
	assert.Empty(t, got)
}
