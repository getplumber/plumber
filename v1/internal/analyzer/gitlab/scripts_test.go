package gitlab

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/report"
)

func ciOf(t *testing.T, main string) *model.Config {
	t.Helper()
	c, err := model.Build(model.Decode(ConfigPath, []byte(main)), nil)
	require.NoError(t, err)
	return c
}

func messages(t *testing.T, logs *bytes.Buffer) []string {
	t.Helper()
	var out []string
	for line := range strings.Lines(logs.String()) {
		var entry struct {
			Level   string `json:"level"`
			Message string `json:"message"`
		}
		require.NoError(t, json.Unmarshal([]byte(line), &entry))
		out = append(out, entry.Level+": "+entry.Message)
	}
	return out
}

func TestFillScripts(t *testing.T) {
	t.Parallel()
	type want struct {
		scripts map[string][]string
	}
	tests := []struct {
		name  string
		needs []check.Need
		want  want
	}{
		{name: "a check needs them", needs: []check.Need{need.Pipeline, need.Scripts}, want: want{scripts: map[string][]string{"a.sh": {"vault kv get x"}}}},
		{name: "no check needs them", needs: []check.Need{need.Pipeline}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc := &document.Document{CI: ciOf(t, "a:\n  script: ./a.sh\n")}
			files := fstest.MapFS{"a.sh": {Data: []byte("vault kv get x\n")}}
			fillScripts(analyzer.Input{Log: zerolog.Nop()}, []check.Control{{Checks: []check.Check{{Needs: tt.needs}}}}, files, doc)
			assert.Equal(t, tt.want, want{scripts: doc.Scripts})
		})
	}
}

type refusing struct{ fstest.MapFS }

func (r refusing) ReadFile(name string) ([]byte, error) {
	if name == "refused.sh" {
		return nil, errors.New("403 Forbidden")
	}
	return r.MapFS.ReadFile(name)
}

func TestReadScripts(t *testing.T) {
	t.Parallel()
	files := refusing{fstest.MapFS{
		"a.sh":    {Data: []byte("# c\nvault kv get x\n")},
		"full.sh": {Data: bytes.Repeat([]byte("x"), maxScriptBytes)},
		"big.sh":  {Data: bytes.Repeat([]byte("x"), maxScriptBytes+1)},
	}}
	type want struct {
		scripts  map[string][]string
		logs     []string
		degraded []report.Degradation
	}
	tests := []struct {
		name string
		ci   string
		want want
	}{
		{name: "read", ci: "a:\n  script: ./a.sh\n", want: want{scripts: map[string][]string{"a.sh": {"vault kv get x"}}}},
		{name: "at the size limit", ci: "a:\n  script: ./full.sh\n", want: want{scripts: map[string][]string{"full.sh": {strings.Repeat("x", maxScriptBytes)}}}},
		{
			name: "missing and too big",
			ci:   "a:\n  script: [./big.sh, ./b.sh]\n",
			want: want{scripts: map[string][]string{}, logs: []string{
				"debug: gitlab: the script b.sh isn't read: open b.sh: file does not exist",
				"warn: gitlab: the script big.sh is over 256 KiB, so what it runs isn't checked",
			}},
		},
		{
			name: "a script the provider refuses, once for every job that runs it",
			ci:   "a:\n  script: ./refused.sh\nb:\n  script: ./refused.sh\n",
			want: want{
				scripts:  map[string][]string{},
				logs:     []string{"warn: gitlab: the script refused.sh isn't read, so what it runs isn't checked: 403 Forbidden"},
				degraded: []report.Degradation{{Subject: "the script refused.sh", Reason: "403 Forbidden"}},
			},
		},
		{name: "no script", ci: "a:\n  script: make\n", want: want{scripts: map[string][]string{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			degraded := &analyzer.Degraded{}
			got := readScripts(analyzer.Input{Log: zerolog.New(&logs).Level(zerolog.DebugLevel), Degraded: degraded}, files, ciOf(t, tt.ci))
			assert.Equal(t, tt.want, want{scripts: got, logs: messages(t, &logs), degraded: degraded.List()})
		})
	}
}

func TestScriptPaths(t *testing.T) {
	t.Parallel()
	type want struct {
		paths []string
	}
	tests := []struct {
		name string
		ci   string
		want want
	}{
		{name: "each path once, in every job", ci: "a:\n  script: [\"./b.sh && ./a.sh\", ./a.sh]\nb:\n  script: bash ci/c.sh\n", want: want{[]string{"a.sh", "b.sh", "ci/c.sh"}}},
		{name: "a trigger job runs no script", ci: "a:\n  trigger: g/p\n  script: ./a.sh\n"},
		{name: "no job", ci: "variables: {}\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{paths: scriptPaths(ciOf(t, tt.ci))})
		})
	}
}
