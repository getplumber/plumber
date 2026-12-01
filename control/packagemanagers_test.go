package control

import (
	"reflect"
	"testing"

	"github.com/getplumber/plumber/configuration"
	opaengine "github.com/getplumber/plumber/internal/engine/opa"
	"github.com/getplumber/plumber/internal/ir"
)

func TestMarkPackageManagersGap(t *testing.T) {
	on, off := true, false
	withLockfile := &configuration.MiseConfig{Lockfile: &configuration.MiseLockfileCheckConfig{}}
	finding := opaengine.Finding{Code: "ISSUE-1001", File: "mise.toml"}
	cases := []struct {
		name       string
		mise       *configuration.MiseConfig
		scan       *ir.MiseScan
		wantReason string
		wantKept   int
	}{
		{name: "no checkout: not evaluated", mise: withLockfile, scan: nil, wantReason: ReasonLaneNotCollected},
		{name: "an unreadable file fails closed with ISSUE-1009: evaluated, findings kept", mise: withLockfile, scan: &ir.MiseScan{UnreadableFiles: []string{"mise.toml"}}, wantKept: 1},
		{name: "a complete scan keeps its findings", mise: withLockfile, scan: &ir.MiseScan{}, wantKept: 1},
		{name: "no check block: config required", mise: &configuration.MiseConfig{Enabled: &on}, wantReason: ReasonConfigRequired},
		{name: "a missing mise block is left alone", mise: nil, wantKept: 1},
		{name: "a disabled mise block is left alone", mise: &configuration.MiseConfig{Enabled: &off, Lockfile: &configuration.MiseLockfileCheckConfig{}}, wantKept: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := &AnalysisResult{
				Pipeline: &ir.NormalizedPipeline{Mise: tc.scan},
				Findings: []opaengine.Finding{finding},
			}
			markPackageManagersGap(r, &configuration.PlumberConfig{Mise: tc.mise})
			reason, _ := r.NotEvaluableReason(controlPackageManagersMustBeCompliant)
			if reason != tc.wantReason {
				t.Errorf("reason = %q, want %q", reason, tc.wantReason)
			}
			if len(r.Findings) != tc.wantKept {
				t.Errorf("findings kept = %d, want %d", len(r.Findings), tc.wantKept)
			}
		})
	}
}

func TestScanPackageManagers(t *testing.T) {
	off := false
	cases := []struct {
		name     string
		mise     *configuration.MiseConfig
		root     string
		wantScan bool
	}{
		{name: "a lockfile check scans the checkout", mise: &configuration.MiseConfig{Lockfile: &configuration.MiseLockfileCheckConfig{}}, root: t.TempDir(), wantScan: true},
		{name: "no checkout: no scan", mise: &configuration.MiseConfig{Lockfile: &configuration.MiseLockfileCheckConfig{}}, root: ""},
		{name: "a missing mise block: no scan", mise: nil, root: t.TempDir()},
		{name: "a disabled mise block: no scan", mise: &configuration.MiseConfig{Enabled: &off, Lockfile: &configuration.MiseLockfileCheckConfig{}}, root: t.TempDir()},
		{name: "no check block: no scan", mise: &configuration.MiseConfig{}, root: t.TempDir()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := &ir.NormalizedPipeline{}
			scanPackageManagers(p, tc.root, &configuration.PlumberConfig{Mise: tc.mise})
			if got := p.Mise != nil; got != tc.wantScan {
				t.Errorf("scanned = %v, want %v", got, tc.wantScan)
			}
		})
	}
}

func TestPackageManagersEngineConfig(t *testing.T) {
	on, off := true, false
	minimum := 3
	cases := []struct {
		name string
		cfg  *configuration.MiseConfig
		want map[string]any
	}{
		{name: "missing mise block", cfg: nil, want: nil},
		{name: "disabled mise block", cfg: &configuration.MiseConfig{Enabled: &off}, want: nil},
		{
			name: "no lockfile block leaves the check out",
			cfg:  &configuration.MiseConfig{ExemptPackages: []string{"node"}, ExemptPaths: []string{"examples/**"}},
			want: map[string]any{"mise": map[string]any{"exemptPackages": []string{"node"}, "exemptPaths": []string{"examples/**"}}},
		},
		{
			name: "lockfile block",
			cfg: &configuration.MiseConfig{Lockfile: &configuration.MiseLockfileCheckConfig{
				RequireChecksums: &on, RequiredPlatforms: []string{"linux-x64"}, MinimumLockfileVersion: &minimum,
			}},
			want: map[string]any{"mise": map[string]any{
				"exemptPackages": []string{},
				"exemptPaths":    []string{},
				"lockfile": map[string]any{
					"requireChecksums":       true,
					"requireProvenance":      []string{},
					"requiredPlatforms":      []string{"linux-x64"},
					"minimumLockfileVersion": 3,
				},
			}},
		},
		{
			name: "an empty lockfile block requires checksums",
			cfg:  &configuration.MiseConfig{Lockfile: &configuration.MiseLockfileCheckConfig{}},
			want: map[string]any{"mise": map[string]any{
				"exemptPackages": []string{},
				"exemptPaths":    []string{},
				"lockfile": map[string]any{
					"requireChecksums":  true,
					"requireProvenance": []string{},
					"requiredPlatforms": []string{},
				},
			}},
		},
		{
			name: "requireChecksums false turns it off",
			cfg:  &configuration.MiseConfig{Lockfile: &configuration.MiseLockfileCheckConfig{RequireChecksums: &off}},
			want: map[string]any{"mise": map[string]any{
				"exemptPackages": []string{},
				"exemptPaths":    []string{},
				"lockfile": map[string]any{
					"requireChecksums":  false,
					"requireProvenance": []string{},
					"requiredPlatforms": []string{},
				},
			}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := packageManagersEngineConfig(tc.cfg)
			if tc.want == nil {
				if got != nil {
					t.Errorf("got %v, want nil", got)
				}
				return
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %#v\nwant %#v", got, tc.want)
			}
		})
	}
}

func TestSkipFilterWithMise(t *testing.T) {
	off := false
	cases := []struct {
		name string
		mise *configuration.MiseConfig
		want []string
	}{
		{name: "a missing mise block skips the control", mise: nil, want: []string{"x", controlPackageManagersMustBeCompliant}},
		{name: "a disabled mise block skips the control", mise: &configuration.MiseConfig{Enabled: &off}, want: []string{"x", controlPackageManagersMustBeCompliant}},
		{name: "an enabled mise block keeps the filter", mise: &configuration.MiseConfig{}, want: []string{"x"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := skipFilterWithMise([]string{"x"}, &configuration.PlumberConfig{Mise: tc.mise})
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRunControls(t *testing.T) {
	off := false
	cases := []struct {
		name        string
		provider    string
		mise        *configuration.MiseConfig
		wantSkipped bool
	}{
		{name: "gitlab, missing mise block", provider: configuration.ProviderGitLab, mise: nil, wantSkipped: true},
		{name: "gitlab, disabled mise block", provider: configuration.ProviderGitLab, mise: &configuration.MiseConfig{Enabled: &off}, wantSkipped: true},
		{name: "gitlab, mise on", provider: configuration.ProviderGitLab, mise: &configuration.MiseConfig{}},
		{name: "github, missing mise block", provider: configuration.ProviderGitHub, mise: nil, wantSkipped: true},
		{name: "github, mise on", provider: configuration.ProviderGitHub, mise: &configuration.MiseConfig{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pc := &configuration.PlumberConfig{Mise: tc.mise}
			providerList := GitLabControls(pc)
			if tc.provider == configuration.ProviderGitHub {
				providerList = GitHubControls(pc)
			}
			got := RunControls(pc, tc.provider)
			if len(got) != len(providerList)+1 {
				t.Fatalf("len = %d, want the %d provider controls plus mise", len(got), len(providerList))
			}
			if !reflect.DeepEqual(got[:len(providerList)], providerList) {
				t.Errorf("the provider controls must come first, unchanged")
			}
			last := got[len(got)-1]
			if last.ControlName != controlPackageManagersMustBeCompliant || last.Skipped != tc.wantSkipped {
				t.Errorf("last entry = %+v, want %s with Skipped=%v", last, controlPackageManagersMustBeCompliant, tc.wantSkipped)
			}
		})
	}
}
