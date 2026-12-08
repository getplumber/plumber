package control

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/getplumber/plumber/configuration"
	opaengine "github.com/getplumber/plumber/internal/engine/opa"
	"github.com/getplumber/plumber/internal/ir"
	"github.com/getplumber/plumber/packagemanager/mise"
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
		{name: "a complete scan keeps its findings", mise: withLockfile, scan: &ir.MiseScan{}, wantKept: 1},
		{name: "no check block: config required", mise: &configuration.MiseConfig{Enabled: &on}, wantReason: ReasonConfigRequired},
		{name: "required alone is a check", mise: &configuration.MiseConfig{Required: true}, scan: &ir.MiseScan{}, wantKept: 1},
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
			reason, _ := r.NotEvaluableReason(controlMiseEnPlace)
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
		// files are written under root before the scan.
		files map[string]string
		// wantErr lists the files the *mise.ReadError names.
		wantErr []string
		// controls and skip are --controls and --skip-controls.
		controls []string
		skip     []string
		// policies are the platform policies the run collects for.
		policies []*configuration.PlumberConfig
		// tracked, when set, makes root a git repository that tracks
		// these files.
		tracked []string
		// wantLocal is the scan's LocalConfigs.
		wantLocal []string
	}{
		{name: "a lockfile check scans the checkout", mise: &configuration.MiseConfig{Lockfile: &configuration.MiseLockfileCheckConfig{}}, root: t.TempDir(), wantScan: true},
		{name: "a versions check alone scans the checkout", mise: &configuration.MiseConfig{Versions: &configuration.MiseVersionsCheckConfig{}}, root: t.TempDir(), wantScan: true},
		{name: "a sources check alone scans the checkout", mise: &configuration.MiseConfig{Sources: &configuration.MiseSourcesCheckConfig{}}, root: t.TempDir(), wantScan: true},
		{name: "a tasks check alone scans the checkout", mise: &configuration.MiseConfig{Tasks: &configuration.MiseTasksCheckConfig{Required: []string{"lint"}}}, root: t.TempDir(), wantScan: true},
		{name: "no checkout: no scan", mise: &configuration.MiseConfig{Lockfile: &configuration.MiseLockfileCheckConfig{}}, root: ""},
		{name: "a missing mise block: no scan", mise: nil, root: t.TempDir()},
		{name: "a disabled mise block: no scan", mise: &configuration.MiseConfig{Enabled: &off, Lockfile: &configuration.MiseLockfileCheckConfig{}}, root: t.TempDir()},
		{name: "no check block: no scan", mise: &configuration.MiseConfig{}, root: t.TempDir()},
		{name: "required alone scans the checkout", mise: &configuration.MiseConfig{Required: true}, root: t.TempDir(), wantScan: true},
		{
			name:    "an unreadable mise file stops the run",
			mise:    &configuration.MiseConfig{Lockfile: &configuration.MiseLockfileCheckConfig{}},
			root:    t.TempDir(),
			files:   map[string]string{"mise.toml": "[tools", "svc/mise.toml": "[tools"},
			wantErr: []string{"mise.toml", "svc/mise.toml"},
		},
		{
			name:     "a platform policy that turns mise on scans the checkout when the run's own config does not",
			mise:     nil,
			root:     t.TempDir(),
			policies: []*configuration.PlumberConfig{{}, {Mise: &configuration.MiseConfig{Lockfile: &configuration.MiseLockfileCheckConfig{}}}},
			files:    map[string]string{"mise.toml": "[tools]\n", ".tool-versions": "node 24\n"},
			wantScan: true,
		},
		{
			name:     "no platform policy turns mise on: no scan",
			mise:     &configuration.MiseConfig{Lockfile: &configuration.MiseLockfileCheckConfig{}},
			root:     t.TempDir(),
			policies: []*configuration.PlumberConfig{{}, {}},
		},
		{
			name: "a broken file only one policy exempts stops the run",
			root: t.TempDir(),
			policies: []*configuration.PlumberConfig{
				{Mise: &configuration.MiseConfig{Lockfile: &configuration.MiseLockfileCheckConfig{}, ExemptPaths: []string{"examples/**"}}},
				{Mise: &configuration.MiseConfig{Required: true}},
			},
			files:   map[string]string{"examples/mise.toml": "[tools"},
			wantErr: []string{"examples/mise.toml"},
		},
		{
			name:     "the versions check alone reads no lockfile, so a broken one does not stop the run",
			mise:     &configuration.MiseConfig{Versions: &configuration.MiseVersionsCheckConfig{}},
			root:     t.TempDir(),
			files:    map[string]string{"mise.toml": "[tools]\nnode = \"24\"\n", "mise.lock": "[tools"},
			wantScan: true,
		},
		{
			name:    "the sources check alone reads lockfiles, so a broken one stops the run",
			mise:    &configuration.MiseConfig{Sources: &configuration.MiseSourcesCheckConfig{}},
			root:    t.TempDir(),
			files:   map[string]string{"mise.toml": "[tools]\nnode = \"24\"\n", "mise.lock": "[tools"},
			wantErr: []string{"mise.lock"},
		},
		{
			name:  "--skip-controls mise-en-place reads nothing, so a broken file does not stop the run",
			mise:  &configuration.MiseConfig{Lockfile: &configuration.MiseLockfileCheckConfig{}},
			root:  t.TempDir(),
			files: map[string]string{"mise.toml": "[tools"},
			skip:  []string{controlMiseEnPlace},
		},
		{
			name:     "--controls without mise-en-place reads nothing",
			mise:     &configuration.MiseConfig{Lockfile: &configuration.MiseLockfileCheckConfig{}},
			root:     t.TempDir(),
			files:    map[string]string{"mise.toml": "[tools"},
			controls: []string{"branchMustBeProtected"},
		},
		{
			name:     "--controls with mise-en-place scans the checkout",
			mise:     &configuration.MiseConfig{Lockfile: &configuration.MiseLockfileCheckConfig{}},
			root:     t.TempDir(),
			controls: []string{controlMiseEnPlace},
			wantScan: true,
		},
		{
			name:     "an unreadable mise file under exemptPaths does not stop the run",
			mise:     &configuration.MiseConfig{Lockfile: &configuration.MiseLockfileCheckConfig{}, ExemptPaths: []string{"examples/**"}},
			root:     t.TempDir(),
			files:    map[string]string{"examples/mise.toml": "[tools"},
			wantScan: true,
		},
		{
			name:     ".tool-versions is not read without the lockfile check",
			mise:     &configuration.MiseConfig{Required: true},
			root:     t.TempDir(),
			files:    map[string]string{"mise.toml": "[tools]\nnode = \"24\"\n", ".tool-versions": "node 24\n"},
			wantScan: true,
		},
		{
			name:      "a local config git does not track is left out of the scan",
			mise:      &configuration.MiseConfig{Required: true},
			root:      t.TempDir(),
			files:     map[string]string{"mise.local.toml": "[tools]\n", "svc/mise.local.toml": "[tools]\n"},
			tracked:   []string{"mise.local.toml"},
			wantScan:  true,
			wantLocal: []string{"mise.local.toml"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for rel, content := range tc.files {
				path := filepath.Join(tc.root, filepath.FromSlash(rel))
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.tracked != nil {
				for _, args := range [][]string{{"init", "-q"}, append([]string{"add", "--"}, tc.tracked...)} {
					cmd := exec.Command("git", args...)
					cmd.Dir = tc.root
					if out, err := cmd.CombinedOutput(); err != nil {
						t.Fatalf("git %v: %v %s", args, err, out)
					}
				}
			}
			p := &ir.NormalizedPipeline{}
			err := scanPackageManagers(p, &configuration.Configuration{
				GitRepoRoot:        tc.root,
				PlumberConfig:      &configuration.PlumberConfig{Mise: tc.mise},
				CollectionConfigs:  tc.policies,
				ControlsFilter:     tc.controls,
				SkipControlsFilter: tc.skip,
			}, packageSource{root: tc.root})
			var gotErr []string
			if readErr, ok := errors.AsType[*mise.ReadError](err); ok {
				for _, f := range readErr.Files {
					gotErr = append(gotErr, f.Path)
				}
			} else if err != nil {
				t.Fatalf("error = %v, want a *mise.ReadError or nil", err)
			}
			if !reflect.DeepEqual(gotErr, tc.wantErr) {
				t.Errorf("unreadable files = %v, want %v", gotErr, tc.wantErr)
			}
			if got := p.Mise != nil; got != tc.wantScan {
				t.Errorf("scanned = %v, want %v", got, tc.wantScan)
			}
			if p.Mise != nil && (len(p.Mise.LocalConfigs) > 0 || len(tc.wantLocal) > 0) && !reflect.DeepEqual(p.Mise.LocalConfigs, tc.wantLocal) {
				t.Errorf("LocalConfigs = %v, want %v", p.Mise.LocalConfigs, tc.wantLocal)
			}
			if p.Mise != nil && len(p.Mise.ToolVersions) > 0 && tc.policies == nil && !tc.mise.LockfileCheckEnabled() {
				t.Errorf("ToolVersions = %v, want none without the lockfile check", p.Mise.ToolVersions)
			}
		})
	}
}

// miseFromYAML loads a .plumber.yaml mise block, so a case goes through
// the same decoding as a user's file.
func miseFromYAML(block string) *configuration.MiseConfig {
	pc, _, _, err := configuration.LoadPlumberConfigFromBytes([]byte("version: \"2.0\"\ngithub:\n  controls: {}"+block+"\n"), "test")
	if err != nil {
		panic(err)
	}
	return pc.Mise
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
			want: map[string]any{"mise": map[string]any{"required": false, "exemptPackages": []string{"node"}, "exemptPaths": []string{"examples/**"}}},
		},
		{
			name: "required is passed on",
			cfg:  &configuration.MiseConfig{Required: true},
			want: map[string]any{"mise": map[string]any{"required": true, "exemptPackages": []string{}, "exemptPaths": []string{}}},
		},
		{
			name: "lockfile block",
			cfg: &configuration.MiseConfig{Lockfile: &configuration.MiseLockfileCheckConfig{
				RequireChecksums: &on, RequiredPlatforms: []string{"linux-x64"}, MinimumLockfileVersion: &minimum,
			}},
			want: map[string]any{"mise": map[string]any{
				"required":       false,
				"exemptPackages": []string{},
				"exemptPaths":    []string{},
				"lockfile": map[string]any{
					"requireChecksums":       true,
					"requireProvenance":      []string{},
					"trustedProvenance":      []string{"slsa", "github-attestations", "cosign", "minisign"},
					"requiredPlatforms":      []string{"linux-x64"},
					"minimumLockfileVersion": 3,
				},
			}},
		},
		{
			name: "lockfile keys loaded from YAML reach the engine",
			cfg: miseFromYAML(`
mise:
  lockfile:
    requireProvenance: ["aqua:*"]
    requiredPlatforms: [linux-x64]
    minimumLockfileVersion: 2`),
			want: map[string]any{"mise": map[string]any{
				"required":       false,
				"exemptPackages": []string{},
				"exemptPaths":    []string{},
				"lockfile": map[string]any{
					"requireChecksums":       true,
					"requireProvenance":      []string{"aqua:*"},
					"trustedProvenance":      []string{"slsa", "github-attestations", "cosign", "minisign"},
					"requiredPlatforms":      []string{"linux-x64"},
					"minimumLockfileVersion": 2,
				},
			}},
		},
		{
			name: "an empty lockfile block requires checksums",
			cfg:  &configuration.MiseConfig{Lockfile: &configuration.MiseLockfileCheckConfig{}},
			want: map[string]any{"mise": map[string]any{
				"required":       false,
				"exemptPackages": []string{},
				"exemptPaths":    []string{},
				"lockfile": map[string]any{
					"requireChecksums":  true,
					"requireProvenance": []string{},
					"trustedProvenance": []string{"slsa", "github-attestations", "cosign", "minisign"},
					"requiredPlatforms": []string{},
				},
			}},
		},
		{
			name: "versions block",
			cfg:  &configuration.MiseConfig{Versions: &configuration.MiseVersionsCheckConfig{ForbiddenVersions: []string{"latest", "ref:*"}}},
			want: map[string]any{"mise": map[string]any{
				"required":       false,
				"exemptPackages": []string{},
				"exemptPaths":    []string{},
				"versions":       map[string]any{"forbiddenVersions": []string{"latest", "ref:*"}},
			}},
		},
		{
			name: "an empty versions block sends an empty list",
			cfg:  &configuration.MiseConfig{Versions: &configuration.MiseVersionsCheckConfig{}},
			want: map[string]any{"mise": map[string]any{
				"required":       false,
				"exemptPackages": []string{},
				"exemptPaths":    []string{},
				"versions":       map[string]any{"forbiddenVersions": []string{}},
			}},
		},
		{
			name: "sources block without trustedRegistries leaves the locked URLs unchecked",
			cfg: &configuration.MiseConfig{Sources: &configuration.MiseSourcesCheckConfig{
				TrustedTools: []string{"core:*", "aqua:*"},
			}},
			want: map[string]any{"mise": map[string]any{
				"required":       false,
				"exemptPackages": []string{},
				"exemptPaths":    []string{},
				"sources": map[string]any{
					"trustedTools":       []string{"core:*", "aqua:*"},
					"trustedReplacement": []string{},
					"trustedOptions":     []string{},
				},
			}},
		},
		{
			name: "an empty trustedRegistries is passed on",
			cfg: &configuration.MiseConfig{Sources: &configuration.MiseSourcesCheckConfig{
				TrustedRegistries:  &[]string{},
				TrustedReplacement: []string{"https://mirror.example/*"},
				TrustedOptions:     []string{"https://ghe.example/*"},
			}},
			want: map[string]any{"mise": map[string]any{
				"required":       false,
				"exemptPackages": []string{},
				"exemptPaths":    []string{},
				"sources": map[string]any{
					"trustedTools":       []string{},
					"trustedRegistries":  []string{},
					"trustedReplacement": []string{"https://mirror.example/*"},
					"trustedOptions":     []string{"https://ghe.example/*"},
				},
			}},
		},
		{
			name: "tasks block",
			cfg:  &configuration.MiseConfig{Tasks: &configuration.MiseTasksCheckConfig{Required: []string{"lint", "test:*"}}},
			want: map[string]any{"mise": map[string]any{
				"required":       false,
				"exemptPackages": []string{},
				"exemptPaths":    []string{},
				"tasks":          map[string]any{"required": []string{"lint", "test:*"}},
			}},
		},
		{
			name: "a disabled tasks block leaves the check out",
			cfg:  &configuration.MiseConfig{Tasks: &configuration.MiseTasksCheckConfig{Enabled: &off}},
			want: map[string]any{"mise": map[string]any{
				"required":       false,
				"exemptPackages": []string{},
				"exemptPaths":    []string{},
			}},
		},
		{
			name: "a disabled sources block leaves the check out",
			cfg:  &configuration.MiseConfig{Sources: &configuration.MiseSourcesCheckConfig{Enabled: &off}},
			want: map[string]any{"mise": map[string]any{
				"required":       false,
				"exemptPackages": []string{},
				"exemptPaths":    []string{},
			}},
		},
		{
			name: "a disabled versions block leaves the check out",
			cfg:  &configuration.MiseConfig{Versions: &configuration.MiseVersionsCheckConfig{Enabled: &off, ForbiddenVersions: []string{"latest"}}},
			want: map[string]any{"mise": map[string]any{
				"required":       false,
				"exemptPackages": []string{},
				"exemptPaths":    []string{},
			}},
		},
		{
			name: "requireChecksums false turns it off",
			cfg:  &configuration.MiseConfig{Lockfile: &configuration.MiseLockfileCheckConfig{RequireChecksums: &off}},
			want: map[string]any{"mise": map[string]any{
				"required":       false,
				"exemptPackages": []string{},
				"exemptPaths":    []string{},
				"lockfile": map[string]any{
					"requireChecksums":  false,
					"requireProvenance": []string{},
					"trustedProvenance": []string{"slsa", "github-attestations", "cosign", "minisign"},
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
		{name: "a missing mise block skips the control", mise: nil, want: []string{"x", controlMiseEnPlace}},
		{name: "a disabled mise block skips the control", mise: &configuration.MiseConfig{Enabled: &off}, want: []string{"x", controlMiseEnPlace}},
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
			if last.ControlName != controlMiseEnPlace || last.Skipped != tc.wantSkipped {
				t.Errorf("last entry = %+v, want %s with Skipped=%v", last, controlMiseEnPlace, tc.wantSkipped)
			}
		})
	}
}

func TestTrackedFiles(t *testing.T) {
	cases := []struct {
		name  string
		git   bool
		paths []string
		want  []string
	}{
		{
			name:  "only the files git tracks are kept",
			git:   true,
			paths: []string{"mise.local.toml", "svc/mise.local.toml"},
			want:  []string{"mise.local.toml"},
		},
		{
			name:  "outside a git repository every file is kept",
			paths: []string{"mise.local.toml", "svc/mise.local.toml"},
			want:  []string{"mise.local.toml", "svc/mise.local.toml"},
		},
		{name: "no file, no git call", git: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for _, rel := range []string{"mise.local.toml", "svc/mise.local.toml"} {
				p := filepath.Join(root, filepath.FromSlash(rel))
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte("[tools]\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.git {
				for _, args := range [][]string{{"init", "-q"}, {"add", "mise.local.toml"}} {
					cmd := exec.Command("git", args...)
					cmd.Dir = root
					if out, err := cmd.CombinedOutput(); err != nil {
						t.Fatalf("git %v: %v %s", args, err, out)
					}
				}
			}
			if got := trackedFiles(root, tc.paths); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("trackedFiles = %v, want %v", got, tc.want)
			}
		})
	}
}
