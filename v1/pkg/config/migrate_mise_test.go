package config

import (
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestMigrateMise(t *testing.T) {
	t.Parallel()
	type want struct {
		yaml    string
		errText string
	}
	tests := []struct {
		name  string
		input string
		want  want
	}{
		{
			name: "every key",
			input: `mise:
  enabled: true
  required: true
  exemptPackages: [node]
  exempt_paths: [examples/**]
  lockfile:
    enabled: true
    requireChecksums: false
    requireProvenance: ["aqua:*"]
    trustedProvenance: [slsa]
    requiredPlatforms: [linux-x64]
    minimumLockfileVersion: 5
  versions: {forbiddenVersions: [latest]}
  sources: {trustedTools: ["core:*"], trustedRegistries: [], trustedReplacement: [r], trustedOptions: [o]}
  tasks: {required: [lint]}
`,
			want: want{yaml: `version: "3.0"
mise:
  enabled: true
  config: {required: {enabled: true}}
  exempt_packages: [node]
  exempt_paths: [examples/**]
  lockfile:
    enabled: true
    checksums: {enabled: false}
    provenance: {required: ["aqua:*"], trusted: [slsa]}
    platforms: {required: [linux-x64]}
    format: {minimum_version: 5}
  versions: {enabled: true, forbidden_versions: {versions: [latest]}}
  sources:
    enabled: true
    tools: {enabled: true, trusted: ["core:*"]}
    registries: {enabled: true, trusted: []}
    replacements: {enabled: true, trusted: [r]}
    options: {enabled: true, trusted: [o]}
  tasks: {enabled: true, required_tasks: {enabled: true, required: [lint]}}
`},
		},
		{
			name:  "sections it leaves out were off, and so was the check on local configs",
			input: "mise: {required: false, lockfile: , versions: {enabled: true}}\n",
			want: want{yaml: `version: "3.0"
mise:
  enabled: true
  config: {required: {enabled: false}, local_files: {enabled: false}}
  lockfile: {enabled: false}
  versions: {enabled: true}
  sources: {enabled: false}
  tasks: {enabled: false}
`},
		},
		{
			name:  "sources with no registries left the URLs unchecked",
			input: "extends: plumber:default\nmise: {enabled: true, sources: {trustedRegistries: }}\n",
			want: want{yaml: `version: "3.0"
mise:
  enabled: true
  sources: {enabled: true, tools: {enabled: true}, replacements: {enabled: true}, options: {enabled: true}}
`},
		},
		{
			name:  "an overlay that turns sections off",
			input: "extends: plumber:default\nmise: {enabled: true, lockfile: {enabled: false}, sources: {enabled: false, trustedRegistries: [a]}, tasks: {enabled: false}}\n",
			want: want{yaml: `version: "3.0"
mise:
  enabled: true
  config: {local_files: {enabled: false}}
  lockfile: {enabled: false}
  sources: {enabled: false, registries: {trusted: [a]}}
  tasks: {enabled: false}
`},
		},
		{
			name:  "a block that has the v1 keys",
			input: "extends: plumber:default\nmise: {enabled: true, lockfile: {checksums: {enabled: false}}}\n",
			want:  want{yaml: "version: \"3.0\"\nmise: {enabled: true, lockfile: {checksums: {enabled: false}}}\n"},
		},
		{
			name:  "a block that has the v1 config control",
			input: "extends: plumber:default\nmise: {enabled: true, config: {required: {enabled: true}}}\n",
			want:  want{yaml: "version: \"3.0\"\nmise: {enabled: true, config: {required: {enabled: true}}}\n"},
		},
		{
			name:  "a block that has the v1 keys, with no extends",
			input: "version: 2.0\nmise: {enabled: true, lockfile: {enabled: false}, sources: {tools: {enabled: false}, registries: {trusted: [a]}}}\n",
			want:  want{yaml: "version: \"3.0\"\nmise: {enabled: true, lockfile: {enabled: false}, sources: {tools: {enabled: false}, registries: {trusted: [a]}}}\n"},
		},
		{
			name:  "unknown keys",
			input: "mise: {bogus: , lockfile: 1, tasks: {required_tasks: [lint]}}\n",
			want:  want{errText: "these keys have no v1 name: mise.bogus, mise.lockfile, mise.tasks.required_tasks: "},
		},
		{
			name:  "one key written twice",
			input: "mise: {lockfile: {requireChecksums: true, require_checksums: false}}\n",
			want:  want{errText: "mise.lockfile.requireChecksums and mise.lockfile.require_checksums both become mise.lockfile.checksums.enabled"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := Migrate([]byte(tt.input))
			if tt.want.errText != "" {
				require.ErrorContains(t, err, tt.want.errText)
				return
			}
			require.NoError(t, err)
			assert.YAMLEq(t, tt.want.yaml, string(got.Data))
			var settings map[string]any
			require.NoError(t, yaml.Unmarshal(got.Data, &settings))
			assert.NoError(t, Check(settings, func(string) bool { return false }), "the migrated file is valid")
		})
	}
}

func TestMisePaths(t *testing.T) {
	t.Parallel()
	for from, to := range misePaths {
		assert.True(t, hasKey(reflect.TypeFor[Config](), append([]string{miseKey}, strings.Split(to, ".")...)), "%s: no %s", from, to)
	}
}
