package attack

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/finding"
)

func TestInstalledTool(t *testing.T) {
	t.Parallel()
	const task = "build:\n  script:\n    - cd app\n    - mise run build\n"
	token := []model.SettingsVariable{{Name: "TOKEN", Environment: "*", Protected: true, Masked: true}}
	tool := func(name, project string) []finding.Install {
		return []finding.Install{{Tool: name, Source: name, Project: project, Platforms: []string{}}}
	}
	type want struct {
		paths []string
	}
	exposed := want{[]string{"C 4 If `node` is compromised, it can use TOKEN"}}
	tests := []struct {
		name      string
		ci        string
		installs  []finding.Install
		variables []model.SettingsVariable
		want      want
	}{
		{name: "a task", ci: task, installs: tool("node", ""), variables: token, want: exposed},
		{name: "a task in the folder of an earlier line", ci: task, installs: tool("node", "app"), variables: token, want: exposed},
		{name: "a task in another folder", ci: task, installs: tool("node", "web"), variables: token},
		{name: "a runner of another platform", ci: task + "  tags: [saas-macos-medium-m1]\n", installs: []finding.Install{{Tool: "node", Source: "node", Platforms: []string{"linux-x64"}}}, variables: token},
		{name: "a job in locked mode", ci: task + "  variables: {MISE_LOCKED: \"1\"}\n", installs: tool("node", ""), variables: token},
		{name: "a pipeline in locked mode", ci: "variables: {MISE_LOCKED: \"1\"}\n" + task, installs: tool("node", ""), variables: token},
		{name: "a job that doesn't inherit the pipeline's locked mode", ci: "variables: {MISE_LOCKED: \"1\"}\n" + task + "  inherit: {variables: false}\n", installs: tool("node", ""), variables: token, want: want{[]string{"C 5 If `node` is compromised, it can use TOKEN"}}},
		{name: "a line locked by an earlier one", ci: "build:\n  script:\n    - export MISE_LOCKED=1\n    - mise install\n", installs: tool("node", ""), variables: token},
		{name: "a job without the repository", ci: task + "  variables: {GIT_STRATEGY: none}\n", installs: tool("node", ""), variables: token},
		{name: "after_script starts at the root", ci: "build:\n  script: [cd app]\n  after_script:\n    - mise install\n", installs: tool("node", "app"), variables: token},
		{name: "a folder of after_script", ci: "build:\n  after_script:\n    - cd app\n    - mise install\n  script: [cd web]\n", installs: tool("node", "app"), variables: token, want: exposed},
		{name: "outside of the repository", ci: "build:\n  script: [cd /tmp, mise install]\n", installs: tool("node", ""), variables: token},
		{name: "any tool, when the command names one", ci: "build:\n  script:\n    - cd app\n    - mise install node\n", installs: tool("*", ""), variables: token, want: want{[]string{"C 4 If `*` is compromised, it can use TOKEN"}}},
		{name: "a job without mise", ci: "build:\n  script: [make]\n", installs: tool("node", ""), variables: token},
		{name: "a tool of the same group", ci: task, installs: tool("gitlab:me/x", ""), variables: token},
		{name: "variables that aren't known", ci: task, installs: tool("node", "")},
		{name: "a finding about no tool", ci: task, variables: token},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ci, err := model.Build(model.Decode(".gitlab-ci.yml", []byte(tt.ci)), nil)
			require.NoError(t, err)
			doc := &document.Document{CI: ci, Project: &model.Project{Path: "Me/app", Host: "gitlab.com"}, Variables: tt.variables}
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
