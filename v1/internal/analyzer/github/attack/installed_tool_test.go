package attack

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/finding"
)

func TestInstalledTool(t *testing.T) {
	t.Parallel()
	const (
		file   = model.WorkflowsDir + "/ci.yml"
		header = `on: push
jobs:
  a:
    runs-on: ubuntu-latest
    env: {K: "${{ secrets.K }}"}
    steps:
      - uses: actions/checkout@v6
`
		run = "      - run: mise run build\n"
	)
	tool := func(name, project string) []finding.Install {
		return []finding.Install{{Tool: name, Source: name, Project: project, Platforms: []string{}}}
	}
	node := tool("node", "")
	type want struct {
		paths []string
	}
	exposed := want{[]string{"C 8 If `node` is compromised, it can use K"}}
	tests := []struct {
		name       string
		workflow   string
		repository string
		installs   []finding.Install
		want       want
	}{
		{name: "a task", workflow: header + run, installs: node, want: exposed},
		{name: "the action", workflow: header + "      - uses: jdx/mise-action@v4\n", installs: node, want: exposed},
		{name: "the action in a folder", workflow: header + "      - uses: jdx/mise-action@v4\n        with: {working_directory: ./app}\n", installs: tool("node", "app"), want: exposed},
		{name: "the action that installs nothing", workflow: header + "      - uses: jdx/mise-action@v4\n        with: {install: false}\n", installs: node},
		{name: "a step locked by its shell", workflow: header + "      - run: MISE_LOCKED=1 mise install\n", installs: node},
		{name: "an action in capitals", workflow: header + "      - uses: JDX/Mise-Action@v4\n", installs: node, want: exposed},
		{name: "the default folder of the runs", workflow: header + "      - run: mise install\n    defaults: {run: {working-directory: $RUNNER_TEMP}}\n", installs: node},
		{name: "a folder of the program", workflow: header + "      - run: mise exec -- tar -C /tmp -xf a.tar\n", installs: node, want: exposed},
		{name: "a step that never runs", workflow: header + run + "        if: false\n", installs: node},
		{name: "a job that never runs", workflow: "on: push\njobs:\n  a:\n    if: false\n    runs-on: ubuntu-latest\n    env: {K: \"${{ secrets.K }}\"}\n    steps:\n      - uses: actions/checkout@v6\n" + run, installs: node},
		{name: "any tool, when the command names one", workflow: header + "      - run: mise -C . install node\n", installs: tool("*", ""), want: want{[]string{"C 8 If `*` is compromised, it can use K"}}},
		{name: "any tool, in a job without mise", workflow: header + "      - run: brew install mise jq\n", installs: tool("*", "")},
		{name: "a job without mise", workflow: header + "      - run: make\n", installs: node},
		{name: "a step in locked mode", workflow: header + run + "        env: {MISE_LOCKED: 1}\n", installs: node},
		{name: "a tool of the same owner", workflow: header + run, repository: "github.com/Acme/app", installs: tool("github:acme/x", "")},
		{name: "a finding about no tool", workflow: header + run},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w, err := model.Parse(file, []byte(tt.workflow))
			require.NoError(t, err)
			doc := &document.Document{Repository: tt.repository, Workflows: []*model.Workflow{w}}
			paths, err := installedTool(t.Context(), doc, []finding.Finding{{Code: "MISE-LOCKFILE-1", File: "mise.toml", Line: 2, Installs: tt.installs}})
			require.NoError(t, err)
			var got []string
			for _, p := range paths {
				got = append(got, fmt.Sprintf("%s %d %s", string(p.Grade), p.Steps[2].Line, p.Title))
			}
			assert.Equal(t, tt.want, want{paths: got})
		})
	}
}
