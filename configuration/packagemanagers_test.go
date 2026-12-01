package configuration

import (
	"slices"
	"strings"
	"testing"
)

func TestMiseConfigDecoding(t *testing.T) {
	cases := []struct {
		name         string
		block        string
		wantErr      string
		wantEnabled  bool
		wantLockfile bool

		wantExemptPaths []string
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
			wantEnabled:  true,
			wantLockfile: true,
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
			wantEnabled:     true,
			wantLockfile:    true,
			wantExemptPaths: []string{"examples/**", "testdata/**"},
		},
		{
			name: "an unknown mise key is a config error",
			block: `
mise:
  versions: {}`,
			wantErr: `unknown key(s) "versions" in mise;`,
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
			var gotPaths []string
			if pc.Mise != nil {
				gotPaths = pc.Mise.ExemptPaths
			}
			if !slices.Equal(gotPaths, tc.wantExemptPaths) {
				t.Errorf("ExemptPaths = %v, want %v", gotPaths, tc.wantExemptPaths)
			}
		})
	}
}
