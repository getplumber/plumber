package runners

import (
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

func TestSubjectReaderOf(t *testing.T) {
	t.Parallel()
	type want struct {
		subjects subjects
	}
	tests := []struct {
		name   string
		text   string
		action string
		want   want
	}{
		{name: "nothing", text: "jobs:\n  a: {runs-on: x}\n"},
		{
			name: "the job's own permissions, not the workflow's",
			text: "permissions: write-all\njobs:\n  a: {permissions: {id-token: write, contents: read}}\n",
			want: want{subjects{Permissions: []string{"contents:read", "id-token:write"}}},
		},
		{
			name: "expressions wherever the job reads them, once each",
			text: `env: {A: "${{ secrets.WORKFLOW }}"}
jobs:
  a:
    if: github.ref == 'x'
    env: {A: "${{ secrets.JOB }}"}
    outputs: {a: "${{ secrets.OUTPUT }}"}
    container: {image: a, env: {A: "${{ secrets.BOX }}"}, credentials: {password: "${{ secrets.BOX_PASSWORD }}"}}
    services:
      db: {image: b, env: {A: "${{ secrets.DB }}"}, credentials: {password: "${{ secrets.DB_PASSWORD }}"}}
    steps:
      - {if: "env.X", uses: Acme/A/b@v1, with: {t: "${{ secrets.JOB }}"}, env: {T: "${{ secrets.STEP }}"}}
      - run: "echo ${{ secrets.RUN }} ${{ secrets.GITHUB_TOKEN }}"
`,
			want: want{subjects{
				Images: []string{"docker.io/a"}, Actions: []string{"acme/a/b"}, Commands: []string{"echo ${{ secrets.RUN }} ${{ secrets.GITHUB_TOKEN }}", "echo $EXPRESSION $EXPRESSION"},
				Expressions: []string{
					"github.ref", "secrets.workflow", "secrets.job", "secrets.output", "secrets.box", "secrets.box_password", "secrets.db", "secrets.db_password",
					"env.x", "secrets.step", "secrets.run", "secrets.github_token",
				},
			}},
		},
		{
			name:   "an action that calls itself: its scripts, its images and what it uses, once",
			text:   "jobs:\n  a:\n    steps: [{uses: ./deploy}, {uses: ./deploy}]\n",
			action: "runs:\n  using: composite\n  steps:\n    - run: docker run --rm acme/tool\n    - uses: acme/vault@v1\n    - uses: ./deploy\n",
			want: want{subjects{
				Images: []string{"docker.io/acme/tool"}, Actions: []string{"./deploy", "acme/vault"}, Commands: []string{"docker run --rm acme/tool"},
			}},
		},
		{
			name:   "the images a step and a called action run",
			text:   "jobs:\n  a:\n    steps: [{uses: \"docker://acme/scan:v8\"}, {uses: ./deploy}]\n",
			action: "runs:\n  using: docker\n  image: docker://acme/vault:1\n",
			want:   want{subjects{Images: []string{"docker.io/acme/scan", "docker.io/acme/vault"}, Actions: []string{"./deploy"}}},
		},
		{
			name: "one script run twice",
			text: "jobs:\n  a:\n    steps: [{run: make}, {run: make}]\n",
			want: want{subjects{Commands: []string{"make"}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			action, err := model.ParseAction("deploy/action.yml", []byte(tt.action))
			require.NoError(t, err)
			action.Plumber.Reference = model.Reference{Path: "deploy"}
			w := workflowOf(t, ciPath, tt.text)
			doc := &document.Document{Workflows: []*model.Workflow{w}, Imports: document.Imports{Actions: []*model.Action{action}}}
			assert.Equal(t, tt.want, want{subjects: newSubjectReader(doc).of(w, w.Jobs[0])})
		})
	}
}

func TestSubjectReaderScript(t *testing.T) {
	t.Parallel()
	type want struct {
		commands []string
	}
	tests := []struct {
		name string
		text string
		want want
	}{
		{name: "no expression", text: "vault \\\n  read x", want: want{[]string{"vault \\", "read x", "vault read x"}}},
		{name: "an expression the shell can't parse", text: "vault \\\n  read ${{ x }}", want: want{[]string{"vault \\", "read ${{ x }}", "vault \\", "read $EXPRESSION", "vault read $EXPRESSION"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := newSubjectReader(&document.Document{})
			assert.Equal(t, tt.want, want{commands: r.script(tt.text).Commands})
			assert.Equal(t, tt.want, want{commands: r.script(tt.text).Commands})
		})
	}
}

func TestSubjectReaderReferences(t *testing.T) {
	t.Parallel()
	type want struct {
		refs []string
	}
	tests := []struct {
		name string
		text string
		want want
	}{
		{name: "no expression", text: "secrets.A"},
		{name: "one, once", text: "${{ secrets.A }}${{ secrets.a }}", want: want{[]string{"secrets.a"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{refs: newSubjectReader(&document.Document{}).references(tt.text)})
		})
	}
}

func TestSubjectReaderWorkflowEnv(t *testing.T) {
	t.Parallel()
	type want struct {
		refs []string
	}
	tests := []struct {
		name string
		env  map[string]model.Scalar
		want want
	}{
		{name: "none"},
		{name: "by name, once each", env: map[string]model.Scalar{"B": {Value: "${{ env.X }}"}, "A": {Value: "${{ secrets.A }}"}, "C": {Value: "${{ secrets.a }}"}}, want: want{[]string{"secrets.a", "env.x"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r, w := newSubjectReader(&document.Document{}), &model.Workflow{Env: tt.env}
			assert.Equal(t, tt.want, want{refs: r.workflowEnv(w)})
			assert.Equal(t, tt.want, want{refs: r.workflowEnv(w)})
		})
	}
}

func TestJobSubjectsValues(t *testing.T) {
	t.Parallel()
	many := map[string]model.Scalar{}
	for i := range document.MaxFileText / 32 {
		many[strconv.Itoa(i)] = model.Scalar{Value: "x"}
	}
	many["z"] = model.Scalar{Value: "${{ secrets.Z }}"}
	type want struct {
		refs []string
	}
	tests := []struct {
		name   string
		values map[string]model.Scalar
		want   want
	}{
		{name: "one", values: map[string]model.Scalar{"a": {Value: "${{ secrets.A }}"}}, want: want{[]string{"secrets.a"}}},
		{name: "over the budget", values: many},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			j := jobSubjects{file: ciPath, reader: newSubjectReader(&document.Document{}), seen: map[subject]bool{}}
			j.values(tt.values)
			assert.Equal(t, tt.want, want{refs: j.out.Expressions})
		})
	}
}

func TestJobSubjectsPermissions(t *testing.T) {
	t.Parallel()
	type want struct {
		count int
		token bool
	}
	tests := []struct {
		name        string
		permissions *model.Permissions
		want        want
	}{
		{name: "none"},
		{name: "every scope", permissions: &model.Permissions{Value: "write-all"}, want: want{len(tokenScopes), true}},
		{name: "every scope that has a read level", permissions: &model.Permissions{Value: "read-all"}, want: want{count: len(tokenScopes) - 1}},
		{name: "another text", permissions: &model.Permissions{Value: "x"}},
		{name: "one scope", permissions: &model.Permissions{Value: map[string]string{"id-token": "write"}}, want: want{1, true}},
		{name: "null", permissions: &model.Permissions{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			j := jobSubjects{reader: newSubjectReader(&document.Document{}), seen: map[subject]bool{}, scripts: map[string]bool{}}
			j.permissions(tt.permissions)
			got := want{count: len(j.out.Permissions)}
			for _, p := range j.out.Permissions {
				got.token = got.token || p == "id-token:write"
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestJobSubjectsStep(t *testing.T) {
	t.Parallel()
	type want struct {
		read     bool
		commands int
		degraded int
	}
	tests := []struct {
		name string
		text string
		want want
	}{
		{name: "within the limit", text: "make", want: want{read: true, commands: 1}},
		{name: "over it", text: strings.Repeat("a", document.MaxFileText), want: want{degraded: 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc := &document.Document{Degraded: &analyzer.Degraded{}}
			j := jobSubjects{file: ciPath, reader: newSubjectReader(doc), seen: map[subject]bool{}, scripts: map[string]bool{}}
			step := model.Step{Run: model.Scalar{Value: tt.text, Line: 1}}
			j.step(step)
			got := want{read: j.step(step), commands: len(j.out.Commands)}
			j.reader.text.Report(doc, "the capabilities of the jobs")
			got.degraded = len(doc.Degraded.List())
			assert.Equal(t, tt.want, got)
		})
	}
}
