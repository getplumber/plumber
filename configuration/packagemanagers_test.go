package configuration

import (
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v2"
)

func TestMiseConfigDecoding(t *testing.T) {
	cases := []struct {
		name         string
		block        string
		wantErr      string
		wantEnabled  bool
		wantLockfile bool
		wantVersions bool
		wantSources  bool
		wantTasks    bool

		wantExemptPaths []string
		wantRequired    bool
		wantAnyCheck    bool
		// wantTrustedProvenance is TrustedProvenanceOrDefault, checked
		// when the lockfile check is on.
		wantTrustedProvenance []string
		// The lockfile check keys, checked when the lockfile check is on.
		wantRequireProvenance      []string
		wantRequiredPlatforms      []string
		wantMinimumLockfileVersion *int
	}{
		{name: "a missing mise block is off", block: ""},
		{
			name: "enabled: false turns mise off",
			block: `
mise:
  enabled: false
  lockfile: {}`,
			wantLockfile: true,
		},
		{
			name: "a present block without enabled is on",
			block: `
mise:
  lockfile:
    requireChecksums: true`,
			wantEnabled:           true,
			wantLockfile:          true,
			wantAnyCheck:          true,
			wantTrustedProvenance: DefaultTrustedProvenance,
		},
		{
			name: "the lockfile check keys decode",
			block: `
mise:
  lockfile:
    requireProvenance: ["aqua:*"]
    requiredPlatforms: [linux-x64, linux-arm64]
    minimumLockfileVersion: 2`,
			wantEnabled:                true,
			wantLockfile:               true,
			wantAnyCheck:               true,
			wantTrustedProvenance:      DefaultTrustedProvenance,
			wantRequireProvenance:      []string{"aqua:*"},
			wantRequiredPlatforms:      []string{"linux-x64", "linux-arm64"},
			wantMinimumLockfileVersion: new(2),
		},
		{
			name: "trustedProvenance replaces the default list",
			block: `
mise:
  lockfile:
    trustedProvenance: [slsa]`,
			wantEnabled:           true,
			wantLockfile:          true,
			wantAnyCheck:          true,
			wantTrustedProvenance: []string{"slsa"},
		},
		{
			name: "an empty trustedProvenance trusts no kind",
			block: `
mise:
  lockfile:
    trustedProvenance: []`,
			wantEnabled:           true,
			wantLockfile:          true,
			wantAnyCheck:          true,
			wantTrustedProvenance: []string{},
		},
		{
			name: "required alone is a check",
			block: `
mise:
  required: true`,
			wantEnabled:  true,
			wantRequired: true,
			wantAnyCheck: true,
		},
		{
			name: "enabled: false turns the lockfile check off",
			block: `
mise:
  lockfile:
    enabled: false`,
			wantEnabled: true,
		},
		{
			name: "an absent lockfile block is off",
			block: `
mise:
  exemptPackages: [node]`,
			wantEnabled: true,
		},
		{
			name: "exemptPaths is read",
			block: `
mise:
  lockfile: {}
  exemptPaths: ["examples/**", "testdata/**"]`,
			wantEnabled:           true,
			wantLockfile:          true,
			wantAnyCheck:          true,
			wantExemptPaths:       []string{"examples/**", "testdata/**"},
			wantTrustedProvenance: DefaultTrustedProvenance,
		},
		{
			name: "a present versions block is on",
			block: `
mise:
  versions:
    forbiddenVersions: [latest]`,
			wantEnabled:  true,
			wantVersions: true,
			wantAnyCheck: true,
		},
		{
			name: "enabled: false turns the versions check off",
			block: `
mise:
  versions:
    enabled: false`,
			wantEnabled: true,
		},
		{
			name: "a present sources block is on",
			block: `
mise:
  sources:
    trustedTools: ["core:*", "aqua:*"]
    trustedRegistries: ["https://github.com/*"]
    trustedReplacement: ["https://mirror.example.com/*"]
    trustedOptions: ["https://ghe.example.com/*"]`,
			wantEnabled:  true,
			wantSources:  true,
			wantAnyCheck: true,
		},
		{
			name: "enabled: false turns the sources check off",
			block: `
mise:
  sources:
    enabled: false`,
			wantEnabled: true,
		},
		{
			name: "an invalid trustedTools glob is a config error",
			block: `
mise:
  sources:
    trustedTools: ["aqua:[x"]`,
			wantErr: `invalid pattern "aqua:[x" in mise.sources.trustedTools`,
		},
		{
			name: "an invalid trustedRegistries glob is a config error",
			block: `
mise:
  sources:
    trustedRegistries: ["https://[x"]`,
			wantErr: `invalid pattern "https://[x" in mise.sources.trustedRegistries`,
		},
		{
			name: "the old authorizedSources key is a config error",
			block: `
mise:
  sources:
    authorizedSources: ["aqua:*"]`,
			wantErr: `unknown key(s) "authorizedSources" in mise.sources`,
		},
		{
			name: "an unknown sources key is a config error",
			block: `
mise:
  sources:
    trustedSources: []`,
			wantErr: `unknown key(s) "trustedSources" in mise.sources`,
		},
		{
			name: "a tasks block with a list is on",
			block: `
mise:
  tasks:
    required: [lint, "test:*"]`,
			wantEnabled:  true,
			wantTasks:    true,
			wantAnyCheck: true,
		},
		{
			name: "a disabled tasks block needs no requirement",
			block: `
mise:
  tasks:
    enabled: false`,
			wantEnabled: true,
		},
		{
			name: "a tasks block with no requirement is a config error",
			block: `
mise:
  tasks: {}`,
			wantErr: `mise.tasks: set 'required'`,
		},
		{
			name: "an empty list is a config error",
			block: `
mise:
  tasks:
    required: []`,
			wantErr: `mise.tasks: set 'required'`,
		},
		{
			name: "the old expression form is a config error",
			block: `
mise:
  tasks:
    required: lint AND test`,
			wantErr: `mise.tasks.required must be a list of task names`,
		},
		{
			name: "the old requiredGroups key is a config error",
			block: `
mise:
  tasks:
    requiredGroups: [[lint]]`,
			wantErr: `unknown key(s) "requiredGroups" in mise.tasks`,
		},
		{
			name: "an invalid task glob is a config error",
			block: `
mise:
  tasks:
    required: ["lint:["]`,
			wantErr: `invalid pattern "lint:[" in mise.tasks.required`,
		},
		{
			name: "an unknown mise key is a config error",
			block: `
mise:
  npm: {}`,
			wantErr: `unknown key(s) "npm" in mise;`,
		},
		{
			name: "an invalid forbiddenVersions glob is a config error",
			block: `
mise:
  versions:
    forbiddenVersions: ["[latest"]`,
			wantErr: `invalid pattern "[latest" in mise.versions.forbiddenVersions`,
		},
		{
			name: "an unknown versions key is a config error",
			block: `
mise:
  versions:
    allowedVersionPattern: '^1$'`,
			wantErr: `unknown key(s) "allowedVersionPattern" in mise.versions`,
		},
		{
			name: "an unknown lockfile key is a config error",
			block: `
mise:
  lockfile:
    requireChecksum: true`,
			wantErr: `unknown key(s) "requireChecksum" in mise.lockfile`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := "version: \"2.0\"\ngithub:\n  controls: {}" + tc.block + "\n"
			pc, _, _, err := LoadPlumberConfigFromBytes([]byte(data), "test")
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if got := pc.Mise.IsEnabled(); got != tc.wantEnabled {
				t.Errorf("IsEnabled = %v, want %v", got, tc.wantEnabled)
			}
			if got := pc.Mise.LockfileCheckEnabled(); got != tc.wantLockfile {
				t.Errorf("LockfileCheckEnabled = %v, want %v", got, tc.wantLockfile)
			}
			if got := pc.Mise.VersionsCheckEnabled(); got != tc.wantVersions {
				t.Errorf("VersionsCheckEnabled = %v, want %v", got, tc.wantVersions)
			}
			if got := pc.Mise.TasksCheckEnabled(); got != tc.wantTasks {
				t.Errorf("TasksCheckEnabled = %v, want %v", got, tc.wantTasks)
			}
			if got := pc.Mise.SourcesCheckEnabled(); got != tc.wantSources {
				t.Errorf("SourcesCheckEnabled = %v, want %v", got, tc.wantSources)
			}
			var gotPaths []string
			if pc.Mise != nil {
				gotPaths = pc.Mise.ExemptPaths
			}
			if !slices.Equal(gotPaths, tc.wantExemptPaths) {
				t.Errorf("ExemptPaths = %v, want %v", gotPaths, tc.wantExemptPaths)
			}
			if got := pc.Mise != nil && pc.Mise.Required; got != tc.wantRequired {
				t.Errorf("Required = %v, want %v", got, tc.wantRequired)
			}
			if got := pc.Mise.IsEnabled() && pc.Mise.AnyCheckEnabled(); got != tc.wantAnyCheck {
				t.Errorf("AnyCheckEnabled = %v, want %v", got, tc.wantAnyCheck)
			}
			if tc.wantLockfile && tc.wantEnabled {
				got := pc.Mise.Lockfile.TrustedProvenanceOrDefault()
				if !slices.Equal(got, tc.wantTrustedProvenance) || (got == nil) != (tc.wantTrustedProvenance == nil) {
					t.Errorf("TrustedProvenanceOrDefault = %#v, want %#v", got, tc.wantTrustedProvenance)
				}
				lf := pc.Mise.Lockfile
				if !slices.Equal(lf.RequireProvenance, tc.wantRequireProvenance) {
					t.Errorf("RequireProvenance = %#v, want %#v", lf.RequireProvenance, tc.wantRequireProvenance)
				}
				if !slices.Equal(lf.RequiredPlatforms, tc.wantRequiredPlatforms) {
					t.Errorf("RequiredPlatforms = %#v, want %#v", lf.RequiredPlatforms, tc.wantRequiredPlatforms)
				}
				if (lf.MinimumLockfileVersion == nil) != (tc.wantMinimumLockfileVersion == nil) ||
					(lf.MinimumLockfileVersion != nil && *lf.MinimumLockfileVersion != *tc.wantMinimumLockfileVersion) {
					t.Errorf("MinimumLockfileVersion = %v, want %v", lf.MinimumLockfileVersion, tc.wantMinimumLockfileVersion)
				}
			}
		})
	}
}

// TestMiseConfigYAMLRoundTrip pins that a list whose emptiness means
// something survives marshal then unmarshal: config slim and the resolver
// write configs back to YAML, and omitempty drops an empty slice.
func TestMiseConfigYAMLRoundTrip(t *testing.T) {
	cases := []struct {
		name  string
		block string
		want  []string
	}{
		{name: "an empty trustedProvenance stays empty", block: "trustedProvenance: []\n", want: []string{}},
		{name: "an absent trustedProvenance stays the default", block: "requireChecksums: true\n", want: DefaultTrustedProvenance},
		{name: "a set trustedProvenance is kept", block: "trustedProvenance: [slsa]\n", want: []string{"slsa"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var c MiseLockfileCheckConfig
			if err := yaml.Unmarshal([]byte(tc.block), &c); err != nil {
				t.Fatal(err)
			}
			out, err := yaml.Marshal(&c)
			if err != nil {
				t.Fatal(err)
			}
			var back MiseLockfileCheckConfig
			if err := yaml.Unmarshal(out, &back); err != nil {
				t.Fatal(err)
			}
			got := back.TrustedProvenanceOrDefault()
			if !slices.Equal(got, tc.want) || (got == nil) != (tc.want == nil) {
				t.Errorf("after a round trip (%q): TrustedProvenanceOrDefault = %#v, want %#v", out, got, tc.want)
			}
		})
	}
}

// An empty trustedRegistries trusts no URL and an absent one checks none:
// a YAML round trip must not turn the first into the second.
func TestMiseSourcesConfigYAMLRoundTrip(t *testing.T) {
	cases := []struct {
		name    string
		block   string
		want    []string
		wantSet bool
	}{
		{name: "an empty trustedRegistries stays set and empty", block: "trustedRegistries: []\n", want: []string{}, wantSet: true},
		{name: "an absent trustedRegistries stays unset", block: "trustedTools: [\"core:*\"]\n"},
		{name: "a set trustedRegistries is kept", block: "trustedRegistries: [\"https://github.com/*\"]\n", want: []string{"https://github.com/*"}, wantSet: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var c MiseSourcesCheckConfig
			if err := yaml.Unmarshal([]byte(tc.block), &c); err != nil {
				t.Fatal(err)
			}
			out, err := yaml.Marshal(&c)
			if err != nil {
				t.Fatal(err)
			}
			var back MiseSourcesCheckConfig
			if err := yaml.Unmarshal(out, &back); err != nil {
				t.Fatal(err)
			}
			got, set := back.TrustedRegistriesList()
			if set != tc.wantSet || !slices.Equal(got, tc.want) || (got == nil) != (tc.want == nil) {
				t.Errorf("after a round trip (%q): TrustedRegistriesList = %#v, %v, want %#v, %v", out, got, set, tc.want, tc.wantSet)
			}
		})
	}
}
