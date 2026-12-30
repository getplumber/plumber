package config

import (
	"bytes"
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/muesli/termenv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	plumberconfig "github.com/getplumber/plumber/v1/internal/config"
)

func TestNewDiffCmd(t *testing.T) {
	t.Parallel()
	overlay := writeFile(t, "version: \"3.0\"\ngithub:\n  workflow:\n    container:\n      enabled: false\n")
	same := writeFile(t, "version: \"3.0\"\n")
	invalid := writeFile(t, "version: \"2.0\"\n")
	type want struct {
		stdout string
		error  string
	}
	tests := []struct {
		name string
		args []string
		want want
	}{
		{name: "changed key", args: []string{"-c", overlay}, want: want{stdout: overlay + " changes 1 key from the default:\n  github.workflow.container.enabled: true → false\n"}},
		{name: "no change", args: []string{"--config", same}, want: want{stdout: same + " changes nothing from the default.\n"}},
		{name: "invalid file", args: []string{"-c", invalid}, want: want{error: "plumber config migrate"}},
		{name: "missing file", args: []string{"-c", filepath.Join(t.TempDir(), "missing.yaml")}, want: want{error: "missing.yaml"}},
		{name: "argument", args: []string{"-c", same, "x"}, want: want{error: `unknown command "x"`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			stdout, err := execute(t, newDiffCmd, tt.args...)
			if tt.want.error != "" {
				assert.ErrorContains(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.stdout, stdout)
		})
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestPrintDiff(t *testing.T) {
	t.Parallel()
	one := []change{{key: "a.enabled", from: "true", to: "false"}}
	two := []change{{key: "a.enabled", from: "true", to: "false"}, {key: "b.tags", from: `["x"]`, to: "[]"}}
	type want struct {
		stdout string
		error  string
	}
	tests := []struct {
		name    string
		changes []change
		colors  termenv.Profile
		failing bool
		want    want
	}{
		{name: "nothing", colors: termenv.Ascii, want: want{stdout: "f.yaml changes nothing from the default.\n"}},
		{name: "one key", colors: termenv.Ascii, changes: one, want: want{stdout: "f.yaml changes 1 key from the default:\n  a.enabled: true → false\n"}},
		{
			name:    "two keys",
			colors:  termenv.Ascii,
			changes: two,
			want:    want{stdout: "f.yaml changes 2 keys from the default:\n  a.enabled: true → false\n  b.tags: [\"x\"] → []\n"},
		},
		{
			name:    "color",
			changes: one,
			colors:  termenv.TrueColor,
			want:    want{stdout: "f.yaml changes 1 key from the default:\n  a.enabled: \033[31mtrue\033[0m → \033[32mfalse\033[0m\n"},
		},
		{name: "write error", colors: termenv.Ascii, failing: true, want: want{error: "write failed"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if tt.failing {
				assert.EqualError(t, printDiff(failingWriter{}, "f.yaml", tt.changes, tt.colors), tt.want.error)
				return
			}
			var out bytes.Buffer
			require.NoError(t, printDiff(&out, "f.yaml", tt.changes, tt.colors))
			assert.Equal(t, tt.want.stdout, out.String())
		})
	}
}

func TestDiff(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		change func(c *plumberconfig.Config)
		want   []change
	}{
		{name: "same as the default", change: func(*plumberconfig.Config) {}, want: nil},
		{
			name: "keys in field order",
			change: func(c *plumberconfig.Config) {
				c.Gitlab.CI.Image.Enabled = false
				c.Github.Workflow.Container.Enabled = false
			},
			want: []change{
				{key: "github.workflow.container.enabled", from: "true", to: "false"},
				{key: "gitlab.ci.image.enabled", from: "true", to: "false"},
			},
		},
		{
			name:   "list",
			change: func(c *plumberconfig.Config) { c.Github.Workflow.Container.ForbiddenTags.Tags = []string{"latest"} },
			want: []change{{
				key:  "github.workflow.container.forbidden_tags.tags",
				from: `["latest","dev","development","staging","main","master"]`,
				to:   `["latest"]`,
			}},
		},
		{
			name:   "pointer set on one side",
			change: func(c *plumberconfig.Config) { c.Analyze.MinScore = new(plumberconfig.MinScore(71)) },
			want:   []change{{key: "analyze.min_score", from: "null", to: `71`}},
		},
		{
			name:   "gate of zero",
			change: func(c *plumberconfig.Config) { c.Analyze.MinScore = new(plumberconfig.MinScore(0)) },
			want:   []change{{key: "analyze.min_score", from: "null", to: `0`}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := plumberconfig.Default()
			tt.change(cfg)
			got, err := diff(plumberconfig.Default(), cfg)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

type walkInner struct {
	Shared string `json:"shared"`
}

type walkSample struct {
	walkInner

	Named    walkInner  `json:"named"`
	Untagged string     `json:",omitempty"`
	Skipped  string     `json:"-"`
	Pointer  *walkInner `json:"pointer"`
	Number   *int       `json:"number"`
	hidden   string
}

type walkBad struct {
	Bad chan int `json:"bad"`
}

func TestWalk(t *testing.T) {
	t.Parallel()
	type want struct {
		changes []change
		error   string
	}
	tests := []struct {
		name string
		base any
		cfg  any
		want want
	}{
		{
			name: "embedded, untagged, skipped and unexported fields",
			base: walkSample{},
			cfg:  walkSample{walkInner: walkInner{Shared: "x"}, Named: walkInner{Shared: "y"}, Untagged: "z", Skipped: "s", hidden: "h"},
			want: want{changes: []change{
				{key: "shared", from: `""`, to: `"x"`},
				{key: "named.shared", from: `""`, to: `"y"`},
				{key: "Untagged", from: `""`, to: `"z"`},
			}},
		},
		{name: "pointer set on one side", base: walkSample{}, cfg: walkSample{Pointer: &walkInner{Shared: "p"}}, want: want{changes: []change{{key: "pointer.shared", from: `""`, to: `"p"`}}}},
		{name: "number set to zero on one side", base: walkSample{}, cfg: walkSample{Number: new(0)}, want: want{changes: []change{{key: "number", from: `null`, to: `0`}}}},
		{name: "number unset on both sides", base: walkSample{}, cfg: walkSample{}},
		{name: "value that can't be encoded", base: walkBad{}, cfg: walkBad{Bad: make(chan int)}, want: want{error: "encode bad: "}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var changes []change
			err := walk("", reflect.ValueOf(tt.base), reflect.ValueOf(tt.cfg), &changes)
			if tt.want.error != "" {
				assert.ErrorContains(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.changes, changes)
		})
	}
}
