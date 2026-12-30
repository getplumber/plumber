package config

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMigrate(t *testing.T) {
	t.Parallel()
	type want struct {
		yaml     string
		current  bool
		comments bool
		unknown  []string
		errText  string
	}
	tests := []struct {
		name    string
		input   string
		want    want
		invalid string
	}{
		{name: "already v1", input: "version: \"3.0\"\ngithub: {}\n", want: want{current: true}},
		{
			name: "v2 overlay",
			input: `version: "2.0"
extends: plumber:default
github:
  controls:
    workflowsMustDeclarePermissions:
      enabled: false
gitlab:
  controls:
    containerImageMustNotUseForbiddenTags:
      enabled: true
`,
			want: want{yaml: `version: "3.0"
github:
  workflow:
    permissions:
      missing_permissions:
        enabled: false
gitlab:
  ci:
    image:
      forbidden_tags:
        enabled: true
`},
		},
		{
			name: "v1 top level",
			input: `version: "1.0"
engine: {}
controls:
  branchMustBeProtected:
    enabled: false
`,
			want: want{yaml: `version: "3.0"
gitlab:
  project:
    protection:
      branches:
        enabled: false
`},
		},
		{
			name:  "top level and gitlab.controls",
			input: "controls:\n  branchMustBeProtected: {enabled: false}\ngitlab:\n  controls: {}\n",
			want:  want{errText: "both controls and gitlab.controls are set: merge them under gitlab.controls"},
		},
		{
			name: "mise enabled written",
			input: `version: "2.0"
mise:
  lockfile:
    requireChecksums: true
  versions:
    enabled: false
  exemptPackages: [node]
`,
			want: want{yaml: `version: "3.0"
mise:
  enabled: true
  lockfile:
    enabled: true
    checksums:
      enabled: true
  versions:
    enabled: false
  sources:
    enabled: false
  tasks:
    enabled: false
  exempt_packages:
    - node
`},
		},
		{
			name: "mise in an overlay",
			input: `version: "2.0"
extends: plumber:default
mise:
  lockfile:
    requireChecksums: false
`,
			want: want{yaml: `version: "3.0"
mise:
  enabled: false
  lockfile:
    enabled: true
    checksums:
      enabled: false
`},
		},
		{
			name: "allowlists without extends",
			input: `github:
  controls:
    githubActionMustComeFromAuthorizedSources:
      trustedGithubActions: [actions/*]
gitlab:
  controls:
    containerImageMustComeFromAuthorizedSources:
      includePlumberDefaults: true
      trustedUrls: [docker.io/*]
`,
			want: want{yaml: `version: "3.0"
github:
  workflow:
    uses:
      authorized_sources:
        trust_github_official_actions: false
        trust_same_org_actions: false
        trusted_github_actions:
          - actions/*
gitlab:
  ci:
    image:
      authorized_sources:
        trusted_urls:
          - docker.io/*
        trust_docker_hub_official_images: false
`},
		},
		{
			name: "allowlist left out without extends",
			input: `gitlab:
  controls:
    containerImageMustComeFromAuthorizedSources:
      enabled: true
`,
			want: want{yaml: `version: "3.0"
gitlab:
  ci:
    image:
      authorized_sources:
        enabled: true
        trusted_urls: []
        trust_docker_hub_official_images: false
`},
		},
		{
			name: "version 3.0 with v0 keys",
			input: `version: "3.0"
gitlab:
  controls:
    branchMustBeProtected:
      enabled: false
`,
			want: want{yaml: `version: "3.0"
gitlab:
  project:
    protection:
      branches:
        enabled: false
`},
		},
		{
			name: "empty version",
			input: `version: ""
extends: plumber:default
gitlab:
  controls:
    branchMustBeProtected:
      enabled: false
`,
			want: want{yaml: `version: "3.0"
gitlab:
  project:
    protection:
      branches:
        enabled: false
`},
		},
		{
			name: "allowlists in an overlay: the built-in list first, then the file's",
			input: `extends: plumber:default
github:
  controls:
    githubActionMustComeFromAuthorizedSources:
      trustedGithubActions: [my-org/*, aws-actions/*]
gitlab:
  controls:
    containerImageMustComeFromAuthorizedSources:
      includePlumberDefaults: false
      trustedUrls: [registry.acme.com/*]
`,
			want: want{yaml: `version: "3.0"
github:
  workflow:
    uses:
      authorized_sources:
        trusted_github_actions:
` + yamlItems(append(Default().Github.Workflow.Uses.AuthorizedSources.TrustedGitHubActions, "my-org/*")) + `gitlab:
  ci:
    image:
      authorized_sources:
        trusted_urls:
          - registry.acme.com/*
`},
		},
		{
			name: "an overlay that turns the built-in list off and lists nothing trusts nothing",
			input: `extends: plumber:default
gitlab:
  controls:
    containerImageMustComeFromAuthorizedSources:
      includePlumberDefaults: false
`,
			want: want{yaml: `version: "3.0"
gitlab:
  ci:
    image:
      authorized_sources:
        trusted_urls: []
`},
		},
		{
			name: "allowlist key alone in an overlay",
			input: `extends: plumber:default
gitlab:
  controls:
    containerImageMustComeFromAuthorizedSources:
      includePlumberDefaults: true
`,
			want: want{yaml: "version: \"3.0\"\n"},
		},
		{name: "non-string key", input: "mise:\n  lockfile:\n    1: true\n", want: want{errText: "mise.lockfile has a key that is not a string"}},
		{name: "non-string key in a list item", input: "capabilities:\n  - {1: a}\n", want: want{errText: "capabilities[0] has a key that is not a string"}},
		{name: "non-string key at the top", input: "1: a\n", want: want{errText: "the configuration has a key that is not a string"}},
		{
			name: "field rename",
			input: `gitlab:
  controls:
    containerImageMustNotUseForbiddenTags:
      containerImagesMustBePinnedByDigest: false
      tags: [latest]
`,
			want: want{yaml: `version: "3.0"
gitlab:
  ci:
    image:
      forbidden_tags:
        tags:
          - latest
        must_be_pinned_by_digest: false
`},
		},
		{
			name: "fields that never applied to GitHub",
			input: `github:
  controls:
    securityJobsMustNotBeWeakened:
      enabled: true
      allowFailureMustBeFalse: {enabled: true}
      rulesMustNotBeRedefined: {enabled: true}
      whenMustNotBeManual: {enabled: true}
gitlab:
  controls:
    securityJobsMustNotBeWeakened:
      rulesMustNotBeRedefined: {enabled: true}
`,
			want: want{yaml: `version: "3.0"
github:
  workflow:
    jobs:
      weakened_security_jobs:
        enabled: true
        allow_failure_must_be_false:
          enabled: true
gitlab:
  ci:
    jobs:
      weakened_security_jobs:
        rules_must_not_be_redefined:
          enabled: true
`},
		},
		{
			name:  "removed control",
			input: "github:\n  controls:\n    releaseWorkflowsMustNotRestoreUntrustedCache:\n      enabled: true\n",
			want:  want{unknown: []string{"github.controls.releaseWorkflowsMustNotRestoreUntrustedCache"}},
		},
		{
			name:  "auth",
			input: "gitlab:\n  auth:\n    requireAuth: true\n",
			want:  want{unknown: []string{"gitlab.auth"}},
		},
		{
			name:  "unknown field",
			input: "gitlab:\n  controls:\n    tagMustBeProtected:\n      notAField: 1\n    branchMustBeProtected:\n      alsoNotAField: 2\n",
			want: want{unknown: []string{
				"gitlab.controls.branchMustBeProtected.alsoNotAField",
				"gitlab.controls.tagMustBeProtected.notAField",
			}},
		},
		{
			name:  "control on the wrong provider",
			input: "github:\n  controls:\n    mergeRequestSettingsMustBeCompliant:\n      enabled: true\n",
			want:  want{unknown: []string{"github.controls.mergeRequestSettingsMustBeCompliant"}},
		},
		{
			name:  "duplicate after rename",
			input: "gitlab:\n  controls:\n    branchMustBeProtected:\n      namePatterns: [main]\n      name_patterns: [dev]\n",
			want: want{errText: "gitlab.controls.branchMustBeProtected.namePatterns and gitlab.controls.branchMustBeProtected.name_patterns " +
				"both become gitlab.project.protection.branches.name_patterns"},
		},
		{
			name:  "control and v1 key",
			input: "github:\n  workflow:\n    container:\n      forbidden_tags: {enabled: true}\n  controls:\n    containerImageMustNotUseForbiddenTags: {enabled: false}\n",
			want: want{errText: "github.controls.containerImageMustNotUseForbiddenTags and github.workflow.container.forbidden_tags " +
				"both become github.workflow.container.forbidden_tags"},
		},
		{
			name:  "no version",
			input: "github:\n  controls:\n    workflowsMustBeValid:\n      enabled: false\n",
			want:  want{yaml: "version: \"3.0\"\ngithub:\n  workflow:\n    syntax:\n      invalid_workflows:\n        enabled: false\n"},
		},
		{name: "int version 2", input: "version: 2\n", want: want{yaml: "version: \"3.0\"\n"}},
		{name: "null version", input: "version:\n", want: want{yaml: "version: \"3.0\"\n"}},
		{name: "unquoted version 3", input: "version: 3\n", want: want{errText: `version must be a string: write version: "3.0", in quotes`}},
		{name: "unquoted version 3.0", input: "version: 3.0\n", want: want{errText: `version must be a string: write version: "3.0", in quotes`}},
		{name: "version in two cases", input: "version: \"2.0\"\nVersion: \"2.0\"\n", want: want{errText: "version and Version both become version"}},
		{name: "version 4.0", input: "version: \"4.0\"\n", want: want{errText: `unsupported version "4.0" (want "3.0")`}},
		{name: "not a mapping", input: "[]\n", want: want{errText: "the configuration is not a mapping"}},
		{name: "invalid YAML", input: "version: [\n", want: want{errText: "parse the configuration: yaml:"}},
		{name: "key twice in the YAML", input: "version: \"2.0\"\nversion: \"2.0\"\n", want: want{errText: `parse the configuration: yaml: unmarshal errors`}},
		{name: "controls not a mapping", input: "controls: [a]\n", want: want{unknown: []string{"controls"}}},
		{
			name:  "top-level controls and gitlab not a mapping",
			input: "controls:\n  branchMustBeProtected: {enabled: false}\ngitlab: 5\n",
			want:  want{errText: "controls and gitlab both become gitlab"},
		},
		{
			name:  "v1 key not a mapping before a control",
			input: "gitlab:\n  ci:\n    image: 5\n  controls:\n    containerImageMustNotUseForbiddenTags: {enabled: true}\n",
			want:  want{errText: "gitlab.ci.image and gitlab.controls.containerImageMustNotUseForbiddenTags both become gitlab.ci.image"},
		},
		{
			name:  "v1 key not a mapping after a control",
			input: "gitlab:\n  project:\n    protection: 5\n  controls:\n    branchMustBeProtected: {enabled: true}\n",
			want:  want{errText: "gitlab.controls.branchMustBeProtected and gitlab.project.protection both become gitlab.project.protection"},
		},
		{
			name:  "duplicate in a list item",
			input: "capabilities:\n  - name: a\n    Name: b\n",
			want:  want{errText: "capabilities[0].Name and capabilities[0].name both become capabilities[0].name"},
		},
		{
			name:  "unknown key in a list item",
			input: "capabilities:\n  - name: a\n  - nme: b\n",
			want:  want{unknown: []string{"capabilities[1].nme"}},
		},
		{name: "list item not a mapping", input: "capabilities: [build]\n", want: want{yaml: "version: \"3.0\"\ncapabilities:\n  - build\n"}, invalid: "capabilities: the value has the wrong shape"},
		{name: "empty", input: "", want: want{yaml: "version: \"3.0\"\n"}},
		{name: "comments", input: "# head\nversion: \"2.0\" # line\n", want: want{yaml: "version: \"3.0\"\n", comments: true}},
		{
			name: "list items renamed",
			input: `capabilities:
  - name: build
    recognizers:
      - tool: make
        githubActions: [actions/setup-go]
`,
			want: want{yaml: `version: "3.0"
capabilities:
  - name: build
    recognizers:
      - tool: make
        github_actions:
          - actions/setup-go
`},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := Migrate([]byte(tt.input))
			switch {
			case tt.want.errText != "":
				require.ErrorContains(t, err, tt.want.errText)
				return
			case tt.want.unknown != nil:
				unknown, ok := errors.AsType[*UnknownKeysError](err)
				require.True(t, ok, "error: %v", err)
				assert.Equal(t, tt.want.unknown, unknown.Keys)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, want{yaml: string(got.Data), current: got.Current, comments: got.Comments})
			if got.Current {
				return
			}
			err = Check(parseYAML(t, string(got.Data)), func(string) bool { return false })
			if tt.invalid != "" {
				assert.EqualError(t, err, tt.invalid)
				return
			}
			assert.NoError(t, err)
		})
	}
}

func yamlItems(items []string) string {
	var b strings.Builder
	for _, item := range items {
		b.WriteString("          - " + item + "\n")
	}
	return b.String()
}

func TestMigrateVersion(t *testing.T) {
	t.Parallel()
	type want struct {
		current bool
		errText string
	}
	tests := []struct {
		name    string
		version any
		want    want
	}{
		{name: "missing", version: nil},
		{name: "v0 string", version: "2.0"},
		{name: "v0 int", version: 1},
		{name: "empty", version: ""},
		{name: "v1", version: "3.0", want: want{current: true}},
		{name: "unsupported", version: "4.0", want: want{errText: `unsupported version "4.0" (want "3.0")`}},
		{name: "float", version: 3.0, want: want{errText: `version must be a string: write version: "3.0", in quotes`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			current, err := migrateVersion(tt.version)
			if tt.want.errText != "" {
				require.EqualError(t, err, tt.want.errText)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, want{current: current})
		})
	}
}

func TestMigrateV0Default(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("testdata/v0-default.plumber.yaml")
	require.NoError(t, err)
	got, err := Migrate(data)
	require.NoError(t, err)
	settings := parseYAML(t, string(got.Data))
	require.NoError(t, Check(settings, func(string) bool { return false }))
	_, err = decode(t, string(got.Data))
	assert.NoError(t, err)
}

func TestUnknownKeysErrorError(t *testing.T) {
	t.Parallel()
	type want struct {
		text string
	}
	tests := []struct {
		name string
		keys []string
		want want
	}{
		{
			name: "two keys",
			keys: []string{"gitlab.auth", "github.controls.a"},
			want: want{text: `these keys have no v1 name: gitlab.auth, github.controls.a: delete them, then run "plumber config migrate" again`},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.text, (&UnknownKeysError{Keys: tt.keys}).Error())
		})
	}
}
