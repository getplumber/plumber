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
	"github.com/getplumber/plumber/v1/pkg/config/control"
)

var on = control.Toggle{Enabled: true}

var (
	workflows   = policy.Need{Name: "workflows", Paths: []string{"/w/*"}, Offline: true}
	variables   = policy.Need{Name: "variables"}
	protections = policy.Need{Name: "protections"}
	ciFile      = policy.Need{Name: "ci", Paths: []string{"/ci"}, Offline: true}
	miseFiles   = policy.Need{Name: "files", Paths: []string{"/w/*", "mise.toml"}, Offline: true}
)

func ctl(name string, checks int, needs ...policy.Need) policy.Control {
	c := policy.Control{Name: name, Needs: needs}
	for range checks {
		c.Checks = append(c.Checks, policy.Check{Name: "check", Config: on})
	}
	return c
}

func analyzers(ran *[]string) []Analyzer {
	return []Analyzer{
		fake{name: "github", provider: "github", markers: []string{"/w/"}, ran: ran,
			controls: []policy.Control{
				ctl("container", 1, workflows, policy.Optional(variables)),
				ctl("workflow", 0, workflows),
				ctl("protection", 1, protections),
			},
			findings: []finding.Finding{{Code: "ISSUE-102", File: "b"}}},
		fake{name: "gitlab", provider: "gitlab", ran: ran,
			controls: []policy.Control{ctl("container", 1, ciFile)}},
		fake{name: "mise", ran: ran,
			controls: []policy.Control{ctl("mise", 1, miseFiles)},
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
		logs      string
		needs     []string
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
				ran:       []string{"github.container", "github.protection", "mise.mise"},
			},
		},
		{
			name: "controls with no file need read no file",
			only: []string{"protection"},
			want: want{analyzers: []string{"github"}, ran: []string{"github.protection"}},
		},
		{
			name:    "offline, a control with a need only the provider gives doesn't run, and an optional one runs",
			offline: true,
			want: want{
				analyzers: []string{"github"},
				paths:     []string{"/w/*"},
				ran:       []string{"github.container"},
				logs:      `{"level":"info","message":"github: offline, the provider isn't read, so these controls don't run: protection"}` + "\n",
				needs:     []string{"github.container: workflows"},
			},
		},
		{
			name:    "offline, a run of provider controls alone",
			offline: true,
			only:    []string{"github.protection"},
			want: want{
				logs: `{"level":"info","message":"github: offline, the provider isn't read, so these controls don't run: protection"}` + "\n",
			},
		},
		{
			name: "a control alone",
			only: []string{"container"},
			want: want{analyzers: []string{"github"}, paths: []string{"/w/*"}, ran: []string{"github.container"}},
		},
		{
			name: "a control after its block",
			only: []string{"mise.mise"},
			want: want{analyzers: []string{"mise"}, paths: []string{"/w/*", "mise.toml"}, ran: []string{"mise.mise"}},
		},
		{
			name: "a skipped control",
			skip: []string{"github.container"},
			want: want{analyzers: []string{"github", "mise"}, paths: []string{"/w/*", "mise.toml"}, ran: []string{"github.protection", "mise.mise"}},
		},
		{
			name: "a skipped control of an analyzer that doesn't run",
			skip: []string{"gitlab.container", "mise"},
			want: want{analyzers: []string{"github"}, paths: []string{"/w/*"}, ran: []string{"github.container", "github.protection"}},
		},
		{
			name: "unknown names",
			only: []string{"bogus", "github.bogus", "bogus"},
			want: want{error: "unknown control names: bogus, github.bogus (valid: container, github.container, github.protection, github.workflow, gitlab.container, mise, mise.mise, protection, workflow)"},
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
			var logs bytes.Buffer
			in := onGitHub
			if tt.offline {
				in = Input{Files: fstest.MapFS{"w/ci.yml": {}}}
			}
			in.Log = zerolog.New(&logs)
			p, err := NewPlan(analyzers(&ran), in, tt.only, tt.skip)
			if tt.want.error != "" {
				require.EqualError(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.analyzers, p.Analyzers())
			assert.Equal(t, tt.want.paths, p.paths())
			if tt.offline {
				var needs []string
				for _, s := range p.steps {
					for _, c := range s.controls {
						for _, n := range c.Needs {
							needs = append(needs, s.analyzer.Name()+"."+c.Name+": "+n.Name)
						}
					}
				}
				assert.Equal(t, tt.want.needs, needs, "offline, the needs only the provider gives are left out")
			}
			_, err = p.Run(t.Context(), Input{Log: zerolog.Nop()})
			require.NoError(t, err)
			assert.Equal(t, tt.want.ran, ran)
			assert.Equal(t, tt.want.logs, logs.String())
		})
	}
}

type cloner struct {
	paths *[]string
	err   error
}

func (cloner) Name() string { return "github" }

func (c cloner) Files(_ context.Context, paths []string) (fs.FS, error) {
	*c.paths = paths
	if c.err != nil {
		return nil, c.err
	}
	return fstest.MapFS{"w/a.yml": {}}, nil
}

func (cloner) Close() error { return nil }

func TestPlanRun(t *testing.T) {
	t.Parallel()
	clone := fstest.MapFS{"w/a.yml": {}}
	type want struct {
		error    string
		findings []finding.Finding
		paths    []string
		files    fs.FS
	}
	tests := []struct {
		name  string
		files fs.FS
		err   error
		want  want
	}{
		{
			name:  "offline, the analyzers read the working directory",
			files: fstest.MapFS{"local": {}},
			want: want{
				findings: []finding.Finding{
					{Code: "ISSUE-1001", Analyzer: "mise", File: "a"},
					{Code: "ISSUE-102", Analyzer: "github", File: "b"},
				},
				files: fstest.MapFS{"local": {}},
			},
		},
		{
			name: "remote, the plan clones the paths of its needs once",
			want: want{
				findings: []finding.Finding{
					{Code: "ISSUE-1001", Analyzer: "mise", File: "a"},
					{Code: "ISSUE-102", Analyzer: "github", File: "b"},
				},
				paths: []string{"/w/*", "mise.toml"},
				files: clone,
			},
		},
		{
			name: "remote, the clone fails",
			err:  errors.New("no git"),
			want: want{error: "no git", paths: []string{"/w/*", "mise.toml"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var paths []string
			var seen Input
			all := analyzers(nil)
			github, ok := all[0].(fake)
			require.True(t, ok)
			github.seen = &seen
			all[0] = github
			p, err := NewPlan(all, onGitHub, nil, nil)
			require.NoError(t, err)
			in := Input{Log: zerolog.Nop(), Files: tt.files}
			if tt.files == nil {
				in.Provider = cloner{paths: &paths, err: tt.err}
			}
			got, err := p.Run(t.Context(), in)
			assert.Equal(t, tt.want.paths, paths)
			if tt.want.error != "" {
				require.EqualError(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.findings, got)
			assert.Equal(t, tt.want.files, seen.Files)
		})
	}
}

func TestPlanRunFails(t *testing.T) {
	t.Parallel()
	broken := fake{name: "github", controls: []policy.Control{ctl("container", 1)}, err: errors.New("boom")}
	p, err := NewPlan([]Analyzer{broken}, onGitHub, nil, nil)
	require.NoError(t, err)
	_, err = p.Run(t.Context(), Input{})
	require.EqualError(t, err, "github: boom")
}

func TestEmptyPlan(t *testing.T) {
	t.Parallel()
	p, err := NewPlan(analyzers(nil), onGitHub, nil, []string{"container", "protection", "mise"})
	require.NoError(t, err)
	assert.True(t, p.Empty())
	assert.Empty(t, p.Analyzers())
	got, err := p.Run(t.Context(), Input{})
	require.NoError(t, err)
	assert.Empty(t, got)
}
