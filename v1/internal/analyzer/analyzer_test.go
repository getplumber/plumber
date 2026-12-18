package analyzer

import (
	"bytes"
	"context"
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
)

type forge string

func (f forge) Name() string                                 { return string(f) }
func (forge) Files(context.Context, []string) (fs.FS, error) { return fstest.MapFS{}, nil }
func (forge) Close() error                                   { return nil }

type fake struct {
	name, provider string
	markers        []string
	flags          []Flag
	controls       []policy.Control
	findings       []finding.Finding
	err            error
	ran            *[]string
	seen           *Input
}

func (f fake) Name() string               { return f.name }
func (f fake) Provider() string           { return f.provider }
func (f fake) Markers() []string          { return f.markers }
func (f fake) Flags() []Flag              { return f.flags }
func (f fake) Controls() []policy.Control { return f.controls }

func (f fake) Run(_ context.Context, in Input, controls []policy.Control) ([]finding.Finding, error) {
	if f.seen != nil {
		*f.seen = in
	}
	if f.ran != nil {
		for _, c := range controls {
			*f.ran = append(*f.ran, f.name+"."+c.Name)
		}
	}
	return f.findings, f.err
}

func TestInputOffline(t *testing.T) {
	t.Parallel()
	assert.True(t, Input{}.Offline())
	assert.False(t, Input{Provider: forge("github")}.Offline())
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
			name: "problems logged",
			doc:  problems{"a.yml: x"},
			want: want{logs: `{"level":"warn","message":"a.yml: x"}` + "\n"},
		},
		{name: "remote, clean", in: Input{Provider: forge("github")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			tt.in.Log = zerolog.New(&logs)
			_, err := Evaluate(t.Context(), tt.in, "github", tt.doc, nil)
			require.EqualError(t, err, "no control to run")
			assert.Equal(t, tt.want.logs, logs.String())
		})
	}
}

var onGitHub = Input{Provider: forge("github")}
