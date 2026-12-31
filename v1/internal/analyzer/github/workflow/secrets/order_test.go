package secrets

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/report"
)

func steps(uses ...string) []model.Step {
	names := map[string]string{"checkout": "actions/checkout@v4", "upload": "actions/upload-artifact@v4"}
	out := make([]model.Step, 0, len(uses))
	for i, u := range uses {
		if name, ok := names[u]; ok {
			u = name
		}
		out = append(out, model.Step{Plumber: model.StepFacts{Line: i + 1}, Uses: u})
	}
	return out
}

func beside(others int, uses ...string) []model.Step {
	out := steps(uses...)
	out[0].Plumber.RunsBeside = others
	return out
}

func gated() *model.Action {
	a := action("a", "checkout", "upload")
	a.Runs.Steps[0].If = "inputs.checkout == 'true'"
	return a
}

func call(checkout string) model.Step {
	return model.Step{Uses: "./a", With: map[string]model.Scalar{"checkout": {Value: checkout}}}
}

func action(name string, uses ...string) *model.Action {
	return &model.Action{Plumber: model.File{Path: name, Reference: model.Reference{Path: name}}, Runs: model.Runs{Steps: steps(uses...)}}
}

func TestOrder(t *testing.T) {
	t.Parallel()
	type want struct {
		later    []string
		degraded []report.Degradation
	}
	tests := []struct {
		name    string
		jobs    [][]model.Step
		actions []*model.Action
		want    want
	}{
		{name: "in one job", jobs: [][]model.Step{steps("upload", "checkout", "upload", "acme/x@v1", "docker://a", "upload")}, want: want{later: []string{"ci.yml:2 ci.yml:3 ci.yml:6"}}},
		{name: "an upload that is still running", jobs: [][]model.Step{beside(1, "upload", "checkout", "checkout")}, want: want{later: []string{"ci.yml:2 ci.yml:1", "ci.yml:3"}}},
		{name: "in another job", jobs: [][]model.Step{steps("checkout"), steps("upload")}, want: want{later: []string{"ci.yml:1"}}},
		{name: "an upload in an action", jobs: [][]model.Step{steps("./a", "checkout", "./a")}, actions: []*model.Action{action("a", "upload")}, want: want{later: []string{"ci.yml:2 a:1"}}},
		{name: "a checkout in an action", jobs: [][]model.Step{steps("./a", "upload")}, actions: []*model.Action{action("a", "checkout")}, want: want{later: []string{"a:1 ci.yml:2"}}},
		{
			name:    "both in the same action, called twice",
			jobs:    [][]model.Step{steps("./a"), steps("./a", "./a", "upload")},
			actions: []*model.Action{action("a", "upload", "checkout", "./b"), action("b", "upload")},
			want:    want{later: []string{"a:2 a:1 b:1 ci.yml:3"}},
		},
		{name: "an action that calls itself", jobs: [][]model.Step{steps("./a")}, actions: []*model.Action{action("a", "checkout", "./a", "upload")}, want: want{later: []string{"a:1 a:3"}}},
		{name: "a checkout that the call turns off", jobs: [][]model.Step{{call("false")}}, actions: []*model.Action{gated()}},
		{name: "a checkout that one of two calls turns off", jobs: [][]model.Step{{call("false")}, {call("true")}}, actions: []*model.Action{gated()}, want: want{later: []string{"a:1 a:2"}}},
		{
			name: "too many steps",
			jobs: [][]model.Step{slices.Concat(steps("checkout"), steps(slices.Repeat([]string{"./a"}, 400)...))},
			actions: []*model.Action{
				action("a", slices.Repeat([]string{"actions/upload-artifact@v4"}, 300)...),
			},
			want: want{degraded: []report.Degradation{{Subject: "the uploads that follow the checkouts of ci.yml", Reason: "the file has too many steps to follow"}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w := &model.Workflow{Plumber: model.File{Path: "ci.yml"}}
			for i, s := range tt.jobs {
				w.Jobs = append(w.Jobs, model.Job{ID: strconv.Itoa(i), Steps: s})
			}
			doc := &document.Document{Workflows: []*model.Workflow{w}, Imports: document.Imports{Actions: tt.actions}, Degraded: &analyzer.Degraded{}}
			input := credentials(doc)
			got := want{degraded: doc.Degraded.List()}
			for _, c := range input.Checkouts {
				text := []string{fmt.Sprintf("%s:%d", c.File, c.Line)}
				for _, i := range c.Later {
					text = append(text, fmt.Sprintf("%s:%d", input.Uploads[i].File, input.Uploads[i].Line))
				}
				got.later = append(got.later, strings.Join(text, " "))
			}
			if tt.want.degraded != nil {
				got.later = nil
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestOrderStep(t *testing.T) {
	t.Parallel()
	const long = document.MaxFileText/2 + 1
	inputs := map[string]model.Scalar{"path": {Value: strings.Repeat("a", long)}}
	type want struct {
		checkouts, uploads int
	}
	tests := []struct {
		name  string
		step  model.Step
		spent int
		want  want
	}{
		{name: "a checkout", step: model.Step{Uses: "actions/checkout@v4"}, want: want{checkouts: 1}},
		{name: "an upload", step: model.Step{Uses: "actions/upload-artifact@v4"}, want: want{uploads: 1}},
		{name: "a checkout with too much text as written", step: model.Step{Uses: "actions/checkout@v4"}, spent: document.MaxFileText},
		{name: "an upload with too much text as written", step: model.Step{Uses: "actions/upload-artifact@v4"}, spent: document.MaxFileText},
		{name: "a checkout with too much text once resolved", step: model.Step{Uses: "actions/checkout@v4", With: inputs}},
		{name: "an upload with too much text once resolved", step: model.Step{Uses: "actions/upload-artifact@v4", With: inputs}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			o := newOrder(&document.Document{})
			o.text = document.Budget{"": tt.spent}
			o.step(place{file: &model.File{Path: "ci.yml"}}, tt.step)
			assert.Equal(t, tt.want, want{checkouts: len(o.checkouts), uploads: len(o.uploads)})
		})
	}
}

func TestOrderInputs(t *testing.T) {
	t.Parallel()
	wrapper := action("a", "checkout", "upload")
	wrapper.Inputs = map[string]model.Input{"hidden": {Default: model.Scalar{Value: "true"}}}
	wrapper.Runs.Steps[0].With = map[string]model.Scalar{"persist-credentials": {Value: "${{ inputs.persist }}"}, "path": {Value: "${{ inputs.dir }}/src"}}
	wrapper.Runs.Steps[1].With = map[string]model.Scalar{"include-hidden-files": {Value: "${{ inputs.hidden }}"}, "path": {Value: "${{ inputs.dir }}\n!x"}}
	type want struct {
		persist, directory, hidden string
		patterns                   []pattern
	}
	tests := []struct {
		name string
		with map[string]model.Scalar
		want want
	}{
		{
			name: "given by the call",
			with: map[string]model.Scalar{"persist": {Value: "false"}, "dir": {Value: "./lib"}},
			want: want{persist: "false", directory: "lib/src", hidden: "true", patterns: []pattern{{Text: "./lib", Path: "lib"}, {Text: "!x", Path: "x", Exclude: true}}},
		},
		{
			name: "not known",
			want: want{
				persist: "${{ inputs.persist }}", directory: "${{ inputs.dir }}/src", hidden: "true",
				patterns: []pattern{{Text: "${{ inputs.dir }}", Path: "${{ inputs.dir }}"}, {Text: "!x", Path: "x", Exclude: true}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			input := credentials(&document.Document{
				Workflows: []*model.Workflow{{Plumber: model.File{Path: "ci.yml"}, Jobs: []model.Job{{Steps: []model.Step{{Uses: "./a", With: tt.with}}}}}},
				Imports:   document.Imports{Actions: []*model.Action{wrapper}}, Degraded: &analyzer.Degraded{},
			})
			require.Len(t, input.Checkouts, 1)
			require.Len(t, input.Uploads, 1)
			c, u := input.Checkouts[0], input.Uploads[0]
			assert.Equal(t, tt.want, want{persist: c.PersistCredentials, directory: c.Directory, hidden: u.HiddenFiles, patterns: u.Patterns})
		})
	}
}

func TestOrderWithin(t *testing.T) {
	t.Parallel()
	type want struct {
		within bool
	}
	tests := []struct {
		name  string
		order order
		text  string
		want  want
	}{
		{name: "nothing yet", text: "a", want: want{within: true}},
		{name: "too much text", text: strings.Repeat("a", document.MaxFileText+1)},
		{name: "too many directories and patterns", order: order{directories: map[string]bool{"a": true, "b": true}, patterns: maxMatches}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.order.text = document.Budget{}
			assert.Equal(t, tt.want.within, tt.order.within(tt.text))
		})
	}
}

func TestOrderAction(t *testing.T) {
	t.Parallel()
	doc := &document.Document{Imports: document.Imports{Actions: []*model.Action{action("a", "upload")}}}
	type want struct {
		kept bool
	}
	tests := []struct {
		name string
		work int
		want want
	}{
		{name: "followed to the end", want: want{kept: true}},
		{name: "stopped by the limit", work: maxFileWork},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			o := newOrder(doc)
			o.text, o.work = document.Budget{}, tt.work
			call := o.calls.Of(model.Step{Uses: "./a"}, model.Reference{}, nil)
			o.action(call)
			_, kept := o.done[call]
			assert.Equal(t, tt.want.kept, kept)
		})
	}
}

func TestRelative(t *testing.T) {
	t.Parallel()
	type want struct {
		path string
	}
	tests := []struct {
		path string
		want want
	}{
		{path: "."},
		{path: "./"},
		{path: "${{ github.workspace }}"},
		{path: "${{github.workspace}}/./"},
		{path: "${{ github.workspace }}/dist/", want: want{path: "dist"}},
		{path: "././a/b", want: want{path: "a/b"}},
		{path: ".git/", want: want{path: ".git"}},
		{path: "a//b/./c", want: want{path: "a/b/c"}},
		{path: "/"},
		{path: "**/", want: want{path: "**"}},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.path, relative(tt.path))
		})
	}
}
