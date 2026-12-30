package analyzer

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/git"
)

type forge string

func (f forge) String() string                           { return "example.com/" + string(f) }
func (f forge) Name() string                             { return string(f) }
func (forge) Remote(context.Context) (git.Remote, error) { return git.Remote{}, nil }
func (forge) Close() error                               { return errors.New("forge closed") }

type fake struct {
	name, provider string
	markers        []string
	pathChecks     []string
	flags          []Flag
	controls       []check.Control
	findings       []finding.Finding
	paths          []finding.Path
	err            error
	pathsErr       error
	judged         *int
	ran            *[]string
	seen           *Input
}

func (f fake) Name() string              { return f.name }
func (f fake) Provider() string          { return f.provider }
func (f fake) Markers() []string         { return f.markers }
func (f fake) Flags() []Flag             { return f.flags }
func (f fake) Controls() []check.Control { return f.controls }
func (f fake) PathChecks(bool) []string  { return f.pathChecks }

func (f fake) Run(_ context.Context, in Input, controls []check.Control) (Result, error) {
	if f.seen != nil {
		*f.seen = in
	}
	if f.ran != nil {
		for _, c := range controls {
			*f.ran = append(*f.ran, f.name+"."+c.Name)
		}
	}
	return Result{Findings: f.findings, Paths: f.finder()}, f.err
}

func (f fake) finder() PathFinder {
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

func TestInputOffline(t *testing.T) {
	t.Parallel()
	assert.True(t, Input{}.Offline())
	assert.False(t, Input{Provider: forge("github")}.Offline())
}

type problems []string

func (p problems) Problems() []string { return p }

func TestEvaluate(t *testing.T) {
	t.Parallel()
	image := map[string]any{"ref": "node:22", "job": "build", "file": "ci.yml", "line": 3, "resolved": true, "tag": "22", "digest": "", "repository": "docker.io/library/node"}
	config := map[string]any{"tags": []string{"latest"}, "must_be_pinned_by_digest": true, "exempt_images": []string{}}
	pinned := check.New("forbidden_tags", "github.workflow.container.forbidden_tags", on, func(problems) (any, error) {
		return map[string]any{"images": []any{image}, "config": config}, nil
	})
	missing := check.New("missing", "github.workflow.container.missing", on, func(problems) (any, error) { return map[string]any{}, nil })
	type want struct {
		findings []finding.Finding
		error    assert.ErrorAssertionFunc
		logs     string
	}
	tests := []struct {
		name     string
		doc      problems
		controls []check.Control
		want     want
	}{
		{
			name:     "the findings of each check, with their control",
			controls: []check.Control{{Name: "container", Checks: []check.Check{pinned}}},
			want: want{
				findings: []finding.Finding{{
					Code: "GH-WORKFLOW-CONTAINER-2", Control: "container", Check: "forbidden_tags", File: "ci.yml", Line: 3, Job: "build",
					Image: "node:22", Tag: "22", Message: "Job `build` uses image `node:22` without a digest.", Refs: []string{"node:22"},
				}},
				error: assert.NoError,
			},
		},
		{
			name: "problems logged",
			doc:  problems{"a.yml: x"},
			want: want{findings: []finding.Finding{}, error: assert.NoError, logs: `{"level":"warn","message":"a.yml: x"}` + "\n"},
		},
		{
			name:     "a check without its policy",
			controls: []check.Control{{Name: "container", Checks: []check.Check{missing}}},
			want:     want{error: errorContains("container.missing: data.github.workflow.container.missing.deny returned no set")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			got, err := Evaluate(t.Context(), Input{Log: zerolog.New(&logs)}, tt.doc, tt.controls)
			tt.want.error(t, err)
			assert.Equal(t, tt.want.findings, got)
			assert.Equal(t, tt.want.logs, logs.String())
		})
	}
}

func errorContains(s string) assert.ErrorAssertionFunc {
	return func(t assert.TestingT, err error, msgAndArgs ...any) bool {
		return assert.ErrorContains(t, err, s, msgAndArgs...)
	}
}

var onGitHub = Input{Provider: forge("github")}
