package main

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/pkg/config"
	"github.com/getplumber/plumber/v1/pkg/config/control"
	configgithub "github.com/getplumber/plumber/v1/pkg/config/github"
)

// writeFile writes content to a new file and returns its path.
func writeFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "x.yaml")
	require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
	return p
}

func TestRun(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..", "..")
	v0 := filepath.Join(root, "..", "defaultConfig", ".plumber.yaml")
	none := filepath.Join(t.TempDir(), "none")
	type want struct {
		error assert.ErrorAssertionFunc
		doc   string // the document the run must write again, byte for byte
	}
	tests := []struct {
		name string
		args []string
		want want
	}{
		{
			// The committed document is up to date with both defaults.
			name: "real defaults",
			args: []string{"-v0", v0},
			want: want{error: assert.NoError, doc: filepath.Join(root, "docs", "default-config-diff.md")},
		},
		{name: "unknown flag", args: []string{"-nope"}, want: want{error: assert.Error}},
		{name: "missing v0", args: []string{"-v0", none}, want: want{error: assert.Error}},
		{name: "a note missing", args: []string{"-v0", writeFile(t, "version: \"3.0\"\n")}, want: want{error: assert.Error}},
		{name: "unwritable output", args: []string{"-v0", v0, "-o", filepath.Join(none, "x.md")}, want: want{error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			out := filepath.Join(t.TempDir(), "doc.md")
			if !tt.want.error(t, run(append([]string{"-o", out}, tt.args...))) || tt.want.doc == "" {
				return
			}
			got, err := os.ReadFile(out)
			require.NoError(t, err)
			want, err := os.ReadFile(tt.want.doc)
			require.NoError(t, err)
			assert.Equal(t, string(want), string(got), "docs/default-config-diff.md is out of date: run `make -C v1 default-config-diff`")
		})
	}
}

func TestReadYAML(t *testing.T) {
	t.Parallel()
	type want struct {
		doc   map[string]any
		error assert.ErrorAssertionFunc
	}
	tests := []struct {
		name string
		path string
		want want
	}{
		{name: "mapping", path: writeFile(t, "a: 1\n"), want: want{doc: map[string]any{"a": 1}, error: assert.NoError}},
		{name: "invalid", path: writeFile(t, "a: [\n"), want: want{error: assert.Error}},
		{name: "missing", path: filepath.Join(t.TempDir(), "none"), want: want{error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := readYAML(tt.path)
			tt.want.error(t, err)
			assert.Equal(t, tt.want.doc, got)
		})
	}
}

func TestLoadV1(t *testing.T) {
	t.Parallel()
	type want struct {
		entries map[string]any
	}
	tests := []struct {
		name   string
		config *config.Config
		want   want
	}{
		{
			name: "controls and other keys",
			config: &config.Config{Version: "3.0", Github: &configgithub.Github{Container: configgithub.Container{
				ImageMustNotUseForbiddenTags: &configgithub.ImageMustNotUseForbiddenTags{Toggle: control.Toggle{Enabled: true}},
			}}},
			want: want{entries: map[string]any{
				"version": "3.0",
				"github.container.image_must_not_use_forbidden_tags": map[string]any{"enabled": true, "must_be_pinned_by_digest": false},
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := loadV1(tt.config)
			require.NoError(t, err)
			assert.Equal(t, tt.want.entries, got)
		})
	}
}

func TestSplitV1(t *testing.T) {
	t.Parallel()
	type want struct {
		entries map[string]any
		error   assert.ErrorAssertionFunc
	}
	tests := []struct {
		name string
		doc  map[string]any
		want want
	}{
		{
			name: "controls and other keys",
			doc:  map[string]any{"version": "3.0", "gitlab": map[string]any{"container": map[string]any{"c": true}}},
			want: want{entries: map[string]any{"version": "3.0", "gitlab.container.c": true}, error: assert.NoError},
		},
		{name: "provider not a mapping", doc: map[string]any{"github": 1}, want: want{error: assert.Error}},
		{name: "topic not a mapping", doc: map[string]any{"gitlab": map[string]any{"container": 1}}, want: want{error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := splitV1(tt.doc)
			tt.want.error(t, err)
			assert.Equal(t, tt.want.entries, got)
		})
	}
}

func TestAsJSON(t *testing.T) {
	t.Parallel()
	type want struct {
		v     any
		error assert.ErrorAssertionFunc
	}
	tests := []struct {
		name string
		v    any
		want want
	}{
		{name: "integer", v: map[string]any{"a": 1}, want: want{v: map[string]any{"a": float64(1)}, error: assert.NoError}},
		{name: "not JSON", v: math.Inf(1), want: want{error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := asJSON(tt.v)
			tt.want.error(t, err)
			assert.Equal(t, tt.want.v, got)
		})
	}
}

func TestLoadV0(t *testing.T) {
	t.Parallel()
	type want struct {
		entries map[string]any
		oldKeys map[string]string
		error   assert.ErrorAssertionFunc
	}
	tests := []struct {
		name    string
		content string
		want    want
	}{
		{
			name:    "controls and other keys",
			content: "version: \"2.0\"\nmise:\n  exemptPaths: []\ngitlab:\n  controls:\n    containerImageMustNotUseForbiddenTags:\n      containerImagesMustBePinnedByDigest: true\n",
			want: want{
				entries: map[string]any{
					"version": "2.0",
					"mise":    map[string]any{"exempt_paths": []any{}},
					"gitlab.container.image_must_not_use_forbidden_tags": map[string]any{"must_be_pinned_by_digest": true},
				},
				oldKeys: map[string]string{
					"gitlab.container.image_must_not_use_forbidden_tags": "gitlab.controls.containerImageMustNotUseForbiddenTags",
				},
				error: assert.NoError,
			},
		},
		{name: "renamed top-level key", content: "fooBar: 1\n", want: want{entries: map[string]any{"foo_bar": float64(1)}, oldKeys: map[string]string{"foo_bar": "fooBar"}, error: assert.NoError}},
		{name: "provider not a mapping", content: "github: 1\n", want: want{error: assert.Error}},
		{name: "controls not a mapping", content: "github:\n  controls: 1\n", want: want{error: assert.Error}},
		{name: "control without a v1 path", content: "github:\n  controls:\n    nope: {}\n", want: want{error: assert.Error}},
		{name: "value JSON can't hold", content: "mise:\n  a: .inf\n", want: want{error: assert.Error}},
		{name: "control value JSON can't hold", content: "github:\n  controls:\n    actionsMustNotBeArchived:\n      a: .inf\n", want: want{error: assert.Error}},
		{name: "invalid YAML", content: "a: [\n", want: want{error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			entries, oldKeys, err := loadV0(writeFile(t, tt.content))
			tt.want.error(t, err)
			assert.Equal(t, tt.want.entries, entries)
			assert.Equal(t, tt.want.oldKeys, oldKeys)
		})
	}
}

func TestSnakeKeys(t *testing.T) {
	t.Parallel()
	type want struct {
		v any
	}
	tests := []struct {
		name string
		v    any
		want want
	}{
		{name: "scalar", v: "aB", want: want{v: "aB"}},
		{name: "nested", v: map[string]any{"aB": []any{map[string]any{"cD": 1}}}, want: want{v: map[string]any{"a_b": []any{map[string]any{"c_d": 1}}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.v, snakeKeys(tt.v))
		})
	}
}

func TestSnake(t *testing.T) {
	t.Parallel()
	type want struct {
		key string
	}
	tests := []struct {
		name string
		key  string
		want want
	}{
		{name: "one word", key: "enabled", want: want{key: "enabled"}},
		{name: "camelCase", key: "trustedUrls", want: want{key: "trusted_urls"}},
		{name: "capitals at the end", key: "preventEditingApprovalRulesInMR", want: want{key: "prevent_editing_approval_rules_in_mr"}},
		{name: "capitals in the middle", key: "allowedCIVariables", want: want{key: "allowed_ci_variables"}},
		{name: "digit", key: "level2Name", want: want{key: "level2_name"}},
		{name: "renamed", key: "containerImagesMustBePinnedByDigest", want: want{key: "must_be_pinned_by_digest"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.key, snake(tt.key))
		})
	}
}

func TestRender(t *testing.T) {
	t.Parallel()
	v0 := map[string]any{"version": "2.0", "same": 1, "gone": true}
	v1 := map[string]any{"version": "3.0", "same": 1, "analyze": map[string]any{"sanity": false}}
	oldKeys := map[string]string{"same": "Same"}
	type want struct {
		doc   []string // pieces the document holds, in order
		error assert.ErrorAssertionFunc
	}
	tests := []struct {
		name  string
		notes map[string]string
		v1    map[string]any
		want  want
	}{
		{
			name:  "every section",
			notes: map[string]string{"version": "Why version.", "analyze": "Why analyze."},
			v1:    v1,
			want: want{doc: []string{
				"| 1 | 1 | 1 | 1 |",
				"## Changed\n\n### version\n\nWhy version.\n\n```diff\n- \"2.0\"\n+ \"3.0\"\n```\n",
				"## New in v1\n\n### analyze\n\nWhy analyze.\n\n```yaml\nsanity: false\n```\n",
				"## Identical\n\nThe same values under v1's key. The v0 key follows when it differs.\n\n- `same` (v0: `Same`)\n",
				"## Only in v0\n\n- `gone`\n",
			}, error: assert.NoError},
		},
		{
			name:  "nothing changed or new",
			notes: map[string]string{},
			v1:    map[string]any{"same": 1, "version": "2.0", "gone": true},
			want: want{doc: []string{
				"## Changed\n\nNone.\n",
				"## New in v1\n\nNone.\n",
				"## Only in v0\n\nNone.\n",
			}, error: assert.NoError},
		},
		{name: "note missing", notes: map[string]string{"version": "Why."}, v1: v1, want: want{error: assert.Error}},
		{
			name:  "changed entry without a value",
			notes: map[string]string{"version": "Why."},
			v1:    map[string]any{"version": nil, "same": 1, "gone": true},
			want:  want{error: assert.Error},
		},
		{
			name:  "new entry without a value",
			notes: map[string]string{"version": "Why.", "analyze": "Why."},
			v1:    map[string]any{"version": "3.0", "analyze": nil},
			want:  want{error: assert.Error},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := render(v0, tt.v1, oldKeys, tt.notes)
			tt.want.error(t, err)
			rest := got
			for _, piece := range tt.want.doc {
				i := strings.Index(rest, piece)
				if !assert.GreaterOrEqual(t, i, 0, "the document lacks, in order:\n%s", piece) {
					return
				}
				rest = rest[i+len(piece):]
			}
		})
	}
}

func TestMarshal(t *testing.T) {
	t.Parallel()
	type want struct {
		yaml  string
		error assert.ErrorAssertionFunc
	}
	tests := []struct {
		name string
		v    any
		want want
	}{
		{name: "mapping", v: map[string]any{"a": 1}, want: want{yaml: "a: 1\n", error: assert.NoError}},
		{name: "nil", want: want{error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := marshal(tt.v)
			tt.want.error(t, err)
			assert.Equal(t, tt.want.yaml, got)
		})
	}
}

func TestWriteChanged(t *testing.T) {
	t.Parallel()
	type want struct {
		text  string
		error assert.ErrorAssertionFunc
	}
	tests := []struct {
		name     string
		oldKey   string
		old, cur any
		want     want
	}{
		{
			name:   "with its v0 key",
			oldKey: "gitlab.controls.x",
			old:    map[string]any{"a": 1},
			cur:    map[string]any{"a": 2},
			want:   want{text: "\n### k\n\nv0: `gitlab.controls.x`\n\nWhy.\n\n```diff\n- a: 1\n+ a: 2\n```\n", error: assert.NoError},
		},
		{name: "old without a value", cur: 1, want: want{error: assert.Error}},
		{name: "new without a value", old: 1, want: want{error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var b strings.Builder
			err := writeChanged(&b, "k", tt.oldKey, tt.old, tt.cur, "Why.")
			tt.want.error(t, err)
			if tt.want.text != "" {
				assert.Equal(t, tt.want.text, b.String())
			}
		})
	}
}

func TestWriteAdded(t *testing.T) {
	t.Parallel()
	type want struct {
		text  string
		error assert.ErrorAssertionFunc
	}
	tests := []struct {
		name string
		cur  any
		want want
	}{
		{name: "mapping", cur: map[string]any{"a": 1}, want: want{text: "\n### k\n\nWhy.\n\n```yaml\na: 1\n```\n", error: assert.NoError}},
		{name: "no value", want: want{error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var b strings.Builder
			err := writeAdded(&b, "k", tt.cur, "Why.")
			tt.want.error(t, err)
			if tt.want.text != "" {
				assert.Equal(t, tt.want.text, b.String())
			}
		})
	}
}

func TestWriteKeys(t *testing.T) {
	t.Parallel()
	type want struct {
		text string
	}
	tests := []struct {
		name string
		keys []string
		want want
	}{
		{name: "none", want: want{text: "None.\n"}},
		{name: "with and without a v0 key", keys: []string{"a", "b"}, want: want{text: "- `a` (v0: `A`)\n- `b`\n"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var b strings.Builder
			writeKeys(&b, tt.keys, map[string]string{"a": "A"})
			assert.Equal(t, tt.want.text, b.String())
		})
	}
}
