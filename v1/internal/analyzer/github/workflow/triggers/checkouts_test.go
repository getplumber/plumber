package triggers

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/dataflow"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/stranger"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/report"
)

func checkoutStep(line int, ref string) model.Step {
	return model.Step{Plumber: model.StepFacts{Line: line}, Uses: "actions/checkout@v6", With: map[string]model.Scalar{"ref": {Value: ref}}}
}

func TestCheckoutsOf(t *testing.T) {
	t.Parallel()
	source := func(ref string) []checkoutRef { return []checkoutRef{{Ref: ref, Excludes: []string{}}} }
	after := func(upstream string) stranger.Event {
		return stranger.Event{
			Key: "workflow_run after an unknown workflow on " + upstream, Name: "workflow_run", File: "ci.yml",
			Types: []string{}, Upstream: stranger.Upstream{Event: upstream, Types: []string{}},
		}
	}
	unknown := []stranger.Event{after("pull_request"), after("pull_request_target"), after("pull_request_review"), after("pull_request_review_comment")}
	type want struct {
		checkouts []checkout
		degraded  []report.Degradation
	}
	tests := []struct {
		name string
		doc  *document.Document
		want want
	}{
		{name: "none", doc: &document.Document{}, want: want{checkouts: []checkout{}}},
		{
			name: "of the workflows and of an imported action, those with a ref",
			doc: &document.Document{
				Workflows: []*model.Workflow{{
					Plumber: model.File{Path: "ci.yml"}, On: model.On{"workflow_run": {Workflows: []string{"CI"}}},
					Jobs: []model.Job{{ID: "a", If: "job", Steps: []model.Step{
						checkoutStep(3, "${{ github.sha }}"), {Uses: "actions/checkout@v6"}, {Uses: "acme/co@v1", If: "step"},
					}}},
				}},
				Imports: document.Imports{Actions: []*model.Action{{
					Plumber: model.File{Path: "co", Reference: model.Reference{Owner: "acme", Repo: "co", Ref: "v1"}}, Runs: model.Runs{Steps: []model.Step{checkoutStep(9, "main")}},
				}}},
			},
			want: want{checkouts: []checkout{
				{
					File: "ci.yml", Line: 3, Job: "a", Refs: source("github.sha"), Events: unknown,
				},
				{
					File: "co", Line: 9, Refs: source("main"), Events: unknown,
				},
			}},
		},
		{
			name: "a ref that can't be followed to the end",
			doc: &document.Document{Workflows: []*model.Workflow{{
				Plumber: model.File{Path: "ci.yml"}, Jobs: []model.Job{{ID: "a", Steps: []model.Step{checkoutStep(3, "${{ "+strings.Repeat("(", 100)+" }}")}}},
			}}},
			want: want{
				checkouts: []checkout{{File: "ci.yml", Line: 3, Job: "a", Refs: source(strings.Repeat("(", 100)), Events: []stranger.Event{}}},
				degraded:  []report.Degradation{{Subject: "the ref of the checkout at ci.yml:3", Reason: "an expression is nested more than 64 levels deep"}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.doc.Degraded = &analyzer.Degraded{}
			assert.Equal(t, tt.want.checkouts, checkoutsOf(tt.doc))
			assert.Equal(t, tt.want.degraded, tt.doc.Degraded.List())
		})
	}
}

func TestRefOf(t *testing.T) {
	t.Parallel()
	with := map[string]model.Scalar{"Ref": {Value: "main"}, "path": {Value: "x"}}
	type want struct {
		ref string
	}
	tests := []struct {
		name string
		step model.Step
		want want
	}{
		{name: "actions/checkout, in any case", step: model.Step{Uses: "Actions/Checkout@v6", With: with}, want: want{ref: "main"}},
		{name: "with no ref", step: model.Step{Uses: "actions/checkout@v6", With: map[string]model.Scalar{"path": {Value: "x"}}}},
		{name: "another action", step: model.Step{Uses: "acme/checkout@v6", With: with}},
		{name: "a script", step: model.Step{Run: model.Scalar{Value: "echo"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.ref, refOf(tt.step))
		})
	}
}

func TestRefs(t *testing.T) {
	t.Parallel()
	sha := dataflow.Source{Ref: "github.sha", Conditions: []string{"github.event_name == 'push'"}}
	via := []finding.Place{{File: "ci.yml", Line: 3}}
	type want struct {
		refs []checkoutRef
	}
	tests := []struct {
		name    string
		written string
		source  dataflow.Source
		want    want
	}{
		{
			name: "sent by a workflow of another event", written: "${{ inputs.sha }}", source: dataflow.Source{Ref: "github.sha", Via: via, Events: []string{"push"}},
			want: want{refs: []checkoutRef{{Ref: "inputs.sha", Excludes: []string{}}, {Ref: "github.sha", Excludes: []string{"fork"}, Via: via}}},
		},
		{
			name: "sent by a workflow of this event", written: "${{ inputs.sha }}", source: dataflow.Source{Ref: "github.sha", Via: via, Events: []string{"fork"}},
			want: want{refs: []checkoutRef{{Ref: "inputs.sha", Excludes: []string{}}, {Ref: "github.sha", Excludes: []string{}, Via: via}}},
		},
		{
			name: "sent by a workflow that nothing starts", written: "${{ inputs.sha }}", source: dataflow.Source{Ref: "github.sha", Via: via, Events: []string{}},
			want: want{refs: []checkoutRef{{Ref: "inputs.sha", Excludes: []string{}}, {Ref: "github.sha", Excludes: []string{"fork"}, Via: via}}},
		},
		{name: "one reference, once", written: "${{ github.sha }}", source: sha, want: want{refs: []checkoutRef{{Ref: "github.sha", Excludes: []string{"fork"}}}}},
		{
			name: "what is written, then where it comes from", written: "${{ env.SHA }}", source: sha,
			want: want{refs: []checkoutRef{{Ref: "env.SHA", Excludes: []string{}}, {Ref: "github.sha", Excludes: []string{"fork"}}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.refs, refs(tt.written, []dataflow.Source{tt.source}, []stranger.Event{{Key: "fork", Name: "fork"}}))
		})
	}
}

func TestGatesOpen(t *testing.T) {
	t.Parallel()
	const onlyPush = "github.event.workflow_run.event == 'push'"
	follows := func(names ...string) *model.Workflow {
		return &model.Workflow{On: model.On{"workflow_run": {Workflows: names}}}
	}
	type want struct {
		events []string
	}
	tests := []struct {
		name string
		runs []start
		ifs  []string
		want want
	}{
		{name: "none"},
		{name: "each event of the workflow before", runs: []start{{workflow: follows("CI")}}, want: want{events: []string{"workflow_run after pull_request", "workflow_run after push"}}},
		{name: "a condition of the checkout", runs: []start{{workflow: follows("CI")}}, ifs: []string{onlyPush}, want: want{events: []string{"workflow_run after push"}}},
		{name: "a condition of the caller", runs: []start{{workflow: follows("CI"), conditions: []string{onlyPush}}}, want: want{events: []string{"workflow_run after push"}}},
		{
			name: "a condition with another way in", runs: []start{{workflow: follows("CI")}}, ifs: []string{onlyPush + " || github.event.workflow_run.event == 'pull_request'"},
			want: want{events: []string{"workflow_run after pull_request", "workflow_run after push"}},
		},
		{
			name: "two ways to the same checkout", runs: []start{{workflow: follows("CI"), conditions: []string{onlyPush}}, {workflow: follows("CI")}},
			want: want{events: []string{"workflow_run after push", "workflow_run after pull_request"}},
		},
		{name: "a workflow that isn't there", runs: []start{{workflow: follows("Gone")}}, want: want{events: []string{"workflow_run after an unknown workflow on pull_request", "workflow_run after an unknown workflow on pull_request_target", "workflow_run after an unknown workflow on pull_request_review", "workflow_run after an unknown workflow on pull_request_review_comment"}}},
		{
			name: "a workflow that isn't there, for one event", runs: []start{{workflow: follows("Gone")}}, ifs: []string{"github.event.workflow_run.event == 'pull_request_target'"},
			want: want{events: []string{"workflow_run after an unknown workflow on pull_request_target"}},
		},
		{name: "no workflow named", runs: []start{{workflow: follows()}}, ifs: []string{onlyPush}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc := &document.Document{Workflows: []*model.Workflow{{Name: "CI", On: model.On{"push": {}, "pull_request": {}}}}}
			var got []string
			for _, e := range newGates(doc).open(tt.runs, tt.ifs) {
				got = append(got, e.Key)
			}
			assert.Equal(t, tt.want.events, got)
		})
	}
}

func TestGatesOpenTypes(t *testing.T) {
	t.Parallel()
	started := func(types ...string) start {
		return start{workflow: &model.Workflow{On: model.On{"pull_request_target": {Types: types}}}}
	}
	tests := []struct {
		name string
		runs []start
		want []string
	}{
		{name: "one", runs: []start{started("opened")}, want: []string{"opened"}},
		{name: "each one once", runs: []start{started("opened"), started("opened", "edited")}, want: []string{"opened", "edited"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := newGates(&document.Document{}).open(tt.runs, nil)
			require.Len(t, got, 1)
			assert.Equal(t, tt.want, got[0].Types)
		})
	}
}

func TestCheckoutsOfCallersWithOtherTypes(t *testing.T) {
	t.Parallel()
	doc := &document.Document{Degraded: &analyzer.Degraded{}}
	for _, file := range []struct{ path, text string }{
		{".github/workflows/opened.yml", "on: {pull_request_target: {types: [opened]}}\njobs: {call: {uses: ./.github/workflows/build.yml}}\n"},
		{".github/workflows/closed.yml", "on: {pull_request_target: {types: [closed]}}\njobs: {call: {uses: ./.github/workflows/build.yml}}\n"},
		{".github/workflows/build.yml", `on: workflow_call
jobs:
  build:
    steps:
      - id: pick
        if: ${{ !github.event.pull_request.head.repo.fork }}
        run: echo "ref=${{ github.event.pull_request.head.sha }}" >> "$GITHUB_OUTPUT"
      - uses: actions/checkout@v6
        with:
          ref: ${{ steps.pick.outputs.ref }}
`},
	} {
		w, err := model.Parse(file.path, []byte(file.text))
		require.NoError(t, err)
		doc.Workflows = append(doc.Workflows, w)
	}
	found := checkoutsOf(doc)
	require.Len(t, found, 1)
	assert.Contains(t, found[0].Refs, checkoutRef{Ref: "github.event.pull_request.head.sha", Excludes: []string{}})
}

func TestStartsOf(t *testing.T) {
	t.Parallel()
	const inside = "github.event.pull_request.head.repo.full_name == github.repository"
	job := func(rest string) string {
		return "on: pull_request_target\njobs:\n  gate:\n    if: " + inside + "\n  build:\n    " + rest
	}
	const steps = "\n    steps:\n      - uses: actions/checkout@v6\n      - uses: ./other\n"
	type want struct {
		conditions [][]string
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "a job that waits for nothing", yaml: job("name: b" + steps), want: want{conditions: [][]string{{}}}},
		{name: "a job behind another", yaml: job("needs: gate" + steps), want: want{conditions: [][]string{{inside}}}},
		{name: "a job that runs anyway", yaml: job("needs: gate\n    if: always()" + steps), want: want{conditions: [][]string{{"always()"}}}},
		{name: "no checkout", yaml: job("name: b\n    steps: [{run: ls}]\n")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w, err := model.Parse("ci.yml", []byte(tt.yaml))
			require.NoError(t, err)
			var got [][]string
			for at, runs := range startsOf(&document.Document{Workflows: []*model.Workflow{w}, Degraded: &analyzer.Degraded{}}) {
				assert.Equal(t, "build", at.job)
				for _, r := range runs {
					got = append(got, append([]string{}, r.conditions...))
				}
			}
			assert.Equal(t, tt.want.conditions, got)
		})
	}
}

func TestWithStart(t *testing.T) {
	t.Parallel()
	w, other := &model.Workflow{Name: "a"}, &model.Workflow{Name: "b"}
	var many []start
	for i := range maxStarts {
		many = append(many, start{w, []string{strconv.Itoa(i)}})
	}
	type want struct {
		added bool
		last  start
	}
	tests := []struct {
		name   string
		starts []start
		start  start
		want   want
	}{
		{name: "the first", start: start{w, []string{"c"}}, want: want{added: true, last: start{w, []string{"c"}}}},
		{name: "the same", starts: []start{{w, []string{"c"}}}, start: start{w, []string{"c"}}, want: want{last: start{w, []string{"c"}}}},
		{name: "one more condition after none", starts: []start{{w, nil}}, start: start{w, []string{"c"}}, want: want{last: start{w, nil}}},
		{name: "of another workflow", starts: []start{{w, nil}}, start: start{other, []string{"c"}}, want: want{added: true, last: start{other, []string{"c"}}}},
		{name: "too many end in one under no condition", starts: many, start: start{w, []string{"c"}}, want: want{added: true, last: start{w, nil}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := withStart(slices.Clone(tt.starts), tt.start)
			assert.Equal(t, tt.want, want{added: len(got) > len(tt.starts), last: got[len(got)-1]})
		})
	}
}

func TestStartsOfUnread(t *testing.T) {
	t.Parallel()
	w := &model.Workflow{On: model.On{"issues": {}}, Plumber: model.File{Path: "ci.yml"}}
	doc := &document.Document{Workflows: []*model.Workflow{w}}
	read := start{w, []string{"c"}}
	type want struct {
		starts []start
	}
	tests := []struct {
		name   string
		starts starts
		want   want
	}{
		{name: "a job that is read", starts: starts{{"ci.yml", "a"}: {read}}, want: want{starts: []start{read}}},
		{name: "a job past the limit, under no condition", want: want{starts: []start{{workflow: w}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.starts, tt.starts.of(doc, "ci.yml", "a"))
		})
	}
}
