package plan

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"slices"
	"testing"
	"testing/fstest"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/config/setting"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/git"
	"github.com/getplumber/plumber/v1/internal/provider"
	"github.com/getplumber/plumber/v1/internal/report"
)

var on = setting.Toggle{Enabled: true}

var (
	workflows   = check.Need{Name: "workflows", Paths: []string{"/w/*"}, Offline: true}
	variables   = check.Need{Name: "variables"}
	protections = check.Need{Name: "protections"}
	ciFile      = check.Need{Name: "ci", Paths: []string{"/ci"}, Offline: true}
	miseFiles   = check.Need{Name: "files", Paths: []string{"/w/*", "mise.toml"}, Offline: true}
)

func ctl(name string, needs ...check.Need) check.Control {
	return check.Control{Name: name, Checks: []check.Check{check.New("check", "p", on, func(any) (any, error) { return struct{}{}, nil }).WithNeeds(needs...)}}
}

type forge string

func (f forge) String() string                           { return "example.com/" + string(f) }
func (f forge) Name() string                             { return string(f) }
func (forge) Remote(context.Context) (git.Remote, error) { return git.Remote{}, nil }
func (forge) Close() error                               { return errors.New("forge closed") }

type fake struct {
	name, provider string
	markers        []string
	pathChecks     []string
	controls       []check.Control
	findings       []finding.Finding
	paths          []finding.Path
	err            error
	pathsErr       error
	judged         *int
	ran            *[]string
	seen           *analyzer.Input
}

func (f fake) Name() string              { return f.name }
func (f fake) Provider() string          { return f.provider }
func (f fake) Markers() []string         { return f.markers }
func (fake) Flags() []analyzer.Flag      { return nil }
func (f fake) Controls() []check.Control { return f.controls }
func (f fake) PathChecks(bool) []string  { return f.pathChecks }

func (f fake) Run(_ context.Context, in analyzer.Input, controls []check.Control) (analyzer.Result, error) {
	if f.seen != nil {
		*f.seen = in
	}
	if f.ran != nil {
		for _, c := range controls {
			*f.ran = append(*f.ran, f.name+"."+c.Name)
		}
	}
	return analyzer.Result{Findings: f.findings, Paths: f.finder()}, f.err
}

func (f fake) finder() analyzer.PathFinder {
	if f.paths == nil && f.pathsErr == nil {
		return nil
	}
	return func(_ context.Context, findings []finding.Finding) ([]finding.Path, error) {
		if f.judged != nil {
			*f.judged = len(findings)
		}
		return slices.Clone(f.paths), f.pathsErr
	}
}

var onGitHub = analyzer.Input{Provider: forge("github")}

type files struct {
	fsys   fs.FS
	err    error
	paths  *[]string
	closed error
}

func (f files) Files(_ context.Context, paths []string) (fs.FS, error) {
	if f.paths != nil {
		*f.paths = paths
	}
	return f.fsys, f.err
}

func (files) Fetch(_ context.Context, globs []string) ([]string, error) { return globs[1:], nil }

func (files) Tracked(_ context.Context, paths []string) []string { return paths[:1] }

func (f files) Close() error { return f.closed }

func (files) String() string { return "workspace" }

func analyzers(ran *[]string) []analyzer.Analyzer {
	images := ctl("workflow.container", workflows, check.Optional(variables))
	images.Checks[0] = images.Checks[0].WarnsOffline("the variables aren't known")
	return []analyzer.Analyzer{
		fake{name: "github", provider: "github", markers: []string{"/w/"}, ran: ran,
			controls: []check.Control{
				images,
				{Name: "workflow.syntax"},
				ctl("repository.protection", protections),
			},
			findings: []finding.Finding{{Code: "GH-WORKFLOW-CONTAINER-1", File: "b"}},
			paths:    []finding.Path{{Grade: "D"}, {Grade: "E"}}},
		fake{name: "gitlab", provider: "gitlab", markers: []string{"/ci"}, ran: ran,
			controls: []check.Control{ctl("ci.image", ciFile), ctl("ci.jobs", ciFile), ctl("project.members", protections)}},
		fake{name: "mise", markers: []string{"mise.toml"}, ran: ran,
			controls: []check.Control{ctl("mise", miseFiles)},
			findings: []finding.Finding{{Code: "MISE-LOCKFILE-1", File: "a"}}},
	}
}

func TestNew(t *testing.T) {
	t.Parallel()
	type want struct {
		error     string
		analyzers []string
		paths     []string
		ran       []string
		logs      string
	}
	tests := []struct {
		name       string
		offline    bool
		only, skip []string
		want       want
	}{
		{
			name: "every applicable analyzer with a control on",
			want: want{
				analyzers: []string{"github", "mise"},
				paths:     []string{"/w/*", "mise.toml"},
				ran:       []string{"github.workflow.container", "github.repository.protection", "mise.mise"},
			},
		},
		{
			name: "controls with no file need read no file",
			only: []string{"github.repository.protection"},
			want: want{analyzers: []string{"github"}, ran: []string{"github.repository.protection"}},
		},
		{
			name:    "offline, a check with a need only the provider gives doesn't run, and an optional one runs",
			offline: true,
			want: want{
				analyzers: []string{"github"},
				paths:     []string{"/w/*"},
				ran:       []string{"github.workflow.container"},
				logs: `{"level":"info","message":"github: offline, the provider isn't read, so these checks don't run: repository.protection.check"}` + "\n" +
					`{"level":"warn","message":"github: offline, the variables aren't known"}` + "\n",
			},
		},
		{
			name:    "offline, a run of provider controls alone",
			offline: true,
			only:    []string{"github.repository.protection"},
			want: want{
				logs: `{"level":"info","message":"github: offline, the provider isn't read, so these checks don't run: repository.protection.check"}` + "\n",
			},
		},
		{
			name: "a control",
			only: []string{"github.workflow.container"},
			want: want{analyzers: []string{"github"}, paths: []string{"/w/*"}, ran: []string{"github.workflow.container"}},
		},
		{
			name: "a control after its block",
			only: []string{"mise.mise"},
			want: want{analyzers: []string{"mise"}, paths: []string{"/w/*", "mise.toml"}, ran: []string{"mise.mise"}},
		},
		{
			name: "a skipped control",
			skip: []string{"github.workflow.container"},
			want: want{analyzers: []string{"github", "mise"}, paths: []string{"/w/*", "mise.toml"}, ran: []string{"github.repository.protection", "mise.mise"}},
		},
		{
			name: "a skipped control of an analyzer that doesn't run",
			skip: []string{"gitlab.ci.image", "mise"},
			want: want{analyzers: []string{"github"}, paths: []string{"/w/*"}, ran: []string{"github.workflow.container", "github.repository.protection"}},
		},
		{
			name: "unknown names",
			only: []string{"bogus", "github.bogus", "bogus", "container", "ci.image", "gitlab"},
			want: want{error: "unknown control names: bogus, github.bogus, container, ci.image, gitlab (valid: github.repository, github.repository.protection, github.workflow, github.workflow.container, github.workflow.syntax, gitlab.ci, gitlab.ci.image, gitlab.ci.jobs, gitlab.project, gitlab.project.members, mise, mise.mise)\nforge closed"},
		},
		{
			name: "a control of an analyzer that doesn't run",
			only: []string{"gitlab.ci.image", "gitlab.ci"},
			want: want{error: "controls that no analyzer of this run has: gitlab.ci.image, gitlab.ci\nforge closed"},
		},
		{
			name: "a control turned off",
			only: []string{"github.workflow.syntax", "github.workflow.container"},
			want: want{error: "controls turned off in the configuration: github.workflow.syntax\nforge closed"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var ran []string
			var logs bytes.Buffer
			o := Options{
				Log:       zerolog.New(&logs),
				Analyzers: analyzers(&ran),
				Workspace: files{fsys: fstest.MapFS{"w/ci.yml": {}}},
				Provider:  forge("github"),
				Only:      tt.only,
				Skip:      tt.skip,
			}
			if tt.offline {
				o.Provider = nil
			}
			p, err := New(t.Context(), o)
			if tt.want.error != "" {
				require.EqualError(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.analyzers, p.Analyzers())
			assert.Equal(t, tt.want.paths, p.paths())
			_, err = p.Run(t.Context())
			require.NoError(t, err)
			assert.Equal(t, tt.want.ran, ran)
			assert.Equal(t, tt.want.logs, logs.String())
		})
	}
}

func TestNewOffline(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		workspace files
		want      string
	}{
		{name: "the workspace can't be read, and is closed", workspace: files{err: errors.New("gone"), closed: errors.New("busy")}, want: "gone\nbusy"},
		{name: "no analyzer has a file in it", workspace: files{fsys: fstest.MapFS{"README.md": {}}}, want: "nothing to analyze in workspace: no file of github (w), gitlab (ci) or mise (mise.toml)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := New(t.Context(), Options{Analyzers: analyzers(nil), Workspace: tt.workspace})
			require.EqualError(t, err, tt.want)
		})
	}
}

func TestNewOfflineWithoutMarkers(t *testing.T) {
	t.Parallel()
	gitlab := fake{name: "gitlab", markers: []string{"/ci"}, controls: []check.Control{ctl("ci.image", ciFile)}}
	mise := fake{name: "mise", controls: []check.Control{ctl("mise", miseFiles)}}
	off := fake{name: "mise", controls: []check.Control{{Name: "mise"}}}
	type want struct {
		analyzers []string
		error     string
	}
	tests := []struct {
		name      string
		analyzers []analyzer.Analyzer
		only      []string
		want      want
	}{
		{name: "an analyzer with no marker runs when a check is on", analyzers: []analyzer.Analyzer{gitlab, mise}, want: want{analyzers: []string{"mise"}}},
		{
			name:      "with every check off, there is nothing to analyze",
			analyzers: []analyzer.Analyzer{gitlab, off},
			want:      want{error: "nothing to analyze in workspace: no file of gitlab (ci) or mise (no check turned on)"},
		},
		{
			name:      "its control asked for by name is turned off",
			analyzers: []analyzer.Analyzer{gitlab, off},
			only:      []string{"mise"},
			want:      want{error: "controls turned off in the configuration: mise"},
		},
		{
			name:      "a control of an analyzer whose files aren't there",
			analyzers: []analyzer.Analyzer{gitlab, mise},
			only:      []string{"gitlab.ci"},
			want:      want{error: "controls that no analyzer of this run has: gitlab.ci"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p, err := New(t.Context(), Options{Log: zerolog.Nop(), Analyzers: tt.analyzers, Workspace: files{fsys: fstest.MapFS{"README.md": {}}}, Only: tt.only})
			if tt.want.error != "" {
				require.EqualError(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.analyzers, p.Analyzers())
		})
	}
}

func TestPlanRun(t *testing.T) {
	t.Parallel()
	type want struct {
		error    string
		findings []finding.Finding
		score    int
		paths    []string
	}
	tests := []struct {
		name     string
		provider provider.Provider
		err      error
		want     want
	}{
		{
			name: "offline, the analyzers whose markers are in the workspace read it",
			want: want{findings: []finding.Finding{{Code: "GH-WORKFLOW-CONTAINER-1", Analyzer: "github", Severity: "low", File: "b"}}, score: 30},
		},
		{
			name:     "remote, the workspace gets the paths of the needs once",
			provider: forge("github"),
			want: want{
				findings: []finding.Finding{
					{Code: "MISE-LOCKFILE-1", Analyzer: "mise", Severity: "low", File: "a"},
					{Code: "GH-WORKFLOW-CONTAINER-1", Analyzer: "github", Severity: "low", File: "b"},
				},
				score: 30,
				paths: []string{"/w/*", "mise.toml"},
			},
		},
		{
			name:     "remote, the workspace fails",
			provider: forge("github"),
			err:      errors.New("no git"),
			want:     want{error: "no git", paths: []string{"/w/*", "mise.toml"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var paths []string
			var seen analyzer.Input
			all := analyzers(nil)
			github, ok := all[0].(fake)
			require.True(t, ok)
			github.seen = &seen
			all[0] = github
			fsys := fstest.MapFS{"w/a.yml": {}}
			ws := files{fsys: fsys, paths: &paths}
			environment := map[string]string{"CI": "true"}
			p, err := New(t.Context(), Options{Log: zerolog.Nop(), Analyzers: all, Workspace: ws, Provider: tt.provider, Environment: environment})
			require.NoError(t, err)
			paths = nil
			ws.err = tt.err
			p.workspace = ws
			got, err := p.Run(t.Context())
			if tt.provider != nil {
				assert.Equal(t, tt.want.paths, paths)
			}
			if tt.want.error != "" {
				require.EqualError(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			attacks := []finding.Path{{Analyzer: "github", Grade: "E"}, {Analyzer: "github", Grade: "D"}}
			assert.Equal(t, report.Report{Findings: tt.want.findings, Paths: attacks, Score: &report.Score{Grade: "E", Points: tt.want.score}, Lines: map[finding.Place]string{}}, got)
			assert.Equal(t, fsys, seen.Files)
			assert.Equal(t, environment, seen.Environment)
			assert.Equal(t, []string{"a"}, seen.Tracked(t.Context(), []string{"a", "b"}))
			refused, err := seen.FetchFiles(t.Context(), []string{"a", "b"})
			require.NoError(t, err)
			assert.Equal(t, []string{"b"}, refused)
		})
	}
}

func TestPlanRunFails(t *testing.T) {
	t.Parallel()
	broken := fake{name: "github", controls: []check.Control{ctl("workflow.container")}, err: errors.New("boom")}
	p, err := New(t.Context(), Options{Analyzers: []analyzer.Analyzer{broken}, Workspace: files{}, Provider: forge("github")})
	require.NoError(t, err)
	_, err = p.Run(t.Context())
	require.EqualError(t, err, "github: boom")
}

func TestPlanRunPaths(t *testing.T) {
	t.Parallel()
	type want struct {
		judged int
		paths  []finding.Path
		error  string
	}
	tests := []struct {
		name string
		err  error
		want want
	}{
		{name: "after the findings of every analyzer", want: want{judged: 2, paths: []finding.Path{{Analyzer: "github", Grade: "C"}}}},
		{name: "a path fails", err: errors.New("boom"), want: want{judged: 2, error: "github: boom"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got want
			first := fake{
				name: "github", controls: []check.Control{ctl("workflow.container")}, findings: []finding.Finding{{Code: "GH-WORKFLOW-CONTAINER-1"}},
				paths: []finding.Path{{Grade: "C"}}, pathsErr: tt.err, judged: &got.judged,
			}
			last := fake{name: "mise", controls: []check.Control{ctl("mise")}, findings: []finding.Finding{{Code: "MISE-LOCKFILE-1"}}}
			p, err := New(t.Context(), Options{Analyzers: []analyzer.Analyzer{first, last}, Workspace: files{}, Provider: forge("github")})
			require.NoError(t, err)
			r, err := p.Run(t.Context())
			if err != nil {
				got.error = err.Error()
			}
			got.paths = r.Paths
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestPlanRanAny(t *testing.T) {
	t.Parallel()
	refused := []report.Degradation{{Subject: "github.workflow.container.a", NotRun: true}}
	two := step{controls: []check.Control{{Checks: make([]check.Check, 2)}}}
	tests := []struct {
		name     string
		steps    []step
		degraded []report.Degradation
		want     bool
	}{
		{name: "no check"},
		{name: "every check", steps: []step{two}, want: true},
		{name: "some checks", steps: []step{two}, degraded: refused, want: true},
		{name: "a failed read stops no check", steps: []step{{controls: []check.Control{{Checks: make([]check.Check, 1)}}}}, degraded: []report.Degradation{{Subject: "a script"}}, want: true},
		{name: "none ran", steps: []step{two}, degraded: slices.Concat(refused, refused)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, (&Plan{steps: tt.steps}).ranAny(tt.degraded))
		})
	}
}

func TestEmptyPlan(t *testing.T) {
	t.Parallel()
	p, err := New(t.Context(), Options{
		Analyzers: analyzers(nil),
		Workspace: files{err: errors.New("not read")},
		Provider:  forge("github"),
		Skip:      []string{"github.workflow", "github.repository", "mise.mise"},
	})
	require.NoError(t, err)
	assert.True(t, p.Empty())
	assert.Empty(t, p.Analyzers())
	got, err := p.Run(t.Context())
	require.NoError(t, err)
	assert.Equal(t, report.Report{Findings: []finding.Finding{}}, got)
}

func TestPlanClose(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		provider provider.Provider
		closed   error
		want     string
	}{
		{name: "offline, the workspace", closed: errors.New("busy"), want: "busy"},
		{name: "remote, the provider and the workspace", provider: forge("github"), closed: errors.New("busy"), want: "forge closed\nbusy"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p, err := New(t.Context(), Options{Analyzers: analyzers(nil), Workspace: files{fsys: fstest.MapFS{"w/ci.yml": {}}, closed: tt.closed}, Provider: tt.provider})
			require.NoError(t, err)
			require.EqualError(t, p.Close(), tt.want)
		})
	}
}

func TestSelected(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		only, skip []string
		want       []string
	}{
		{name: "no filter", want: []string{"ci.image", "ci.variables", "project.variables"}},
		{name: "a control", only: []string{"gitlab.ci.variables"}, want: []string{"ci.variables"}},
		{name: "a group", only: []string{"gitlab.ci"}, want: []string{"ci.image", "ci.variables"}},
		{name: "a skipped group", skip: []string{"gitlab.ci"}, want: []string{"project.variables"}},
		{name: "a group without one of its controls", only: []string{"gitlab.ci"}, skip: []string{"gitlab.ci.image"}, want: []string{"ci.variables"}},
		{name: "neither a bare name nor the block", only: []string{"variables", "ci", "gitlab", "github.ci"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got []string
			for _, c := range []string{"ci.image", "ci.variables", "project.variables"} {
				if selected(tt.only, tt.skip, "gitlab", c) {
					got = append(got, c)
				}
			}
			assert.Equal(t, tt.want, got)
		})
	}
}
