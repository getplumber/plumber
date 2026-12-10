package policies_test

import (
	"context"
	"reflect"
	"sort"
	"testing"

	"github.com/getplumber/plumber/internal/ir"
	"github.com/getplumber/plumber/policies"

	opaengine "github.com/getplumber/plumber/internal/engine/opa"
)

// miseLockCfg is the Rego config of mise-en-place with the
// mise lockfile check on, extended by extra.
func miseLockCfg(extra map[string]any, exempt ...string) map[string]any {
	lockfile := map[string]any{
		"requireChecksums":  true,
		"requireProvenance": []string{},
		"trustedProvenance": []string{"slsa", "github-attestations", "cosign", "minisign"},
		"requiredPlatforms": []string{},
	}
	for k, v := range extra {
		lockfile[k] = v
	}
	if exempt == nil {
		exempt = []string{}
	}
	return map[string]any{
		"mise-en-place": map[string]any{
			"mise": map[string]any{"lockfile": lockfile, "exemptPackages": exempt},
		},
	}
}

// withExemptPaths sets mise.exemptPaths on a config built by miseLockCfg.
func withExemptPaths(cfg map[string]any, paths ...string) map[string]any {
	cfg["mise-en-place"].(map[string]any)["mise"].(map[string]any)["exemptPaths"] = paths
	return cfg
}

// locked builds a lock entry with one platform per (platform, checksum)
// pair; an empty checksum leaves it out.
func locked(version, backend string, platforms ...[2]string) *ir.MiseLockEntry {
	e := &ir.MiseLockEntry{Version: version, Backend: backend}
	for _, p := range platforms {
		e.Platforms = append(e.Platforms, ir.MiseLockPlatform{
			Platform: p[0], URL: "https://example.com/" + p[0], Checksum: p[1],
		})
	}
	return e
}

// miseConfig is mise.toml paired with a present mise.lock in format 5.
func miseConfig(tools ...ir.MiseTool) ir.MiseConfig {
	return ir.MiseConfig{
		Path:     "mise.toml",
		Lockfile: ir.MiseLockfile{Path: "mise.lock", Present: true, Version: 5},
		Tools:    tools,
	}
}

// miseFindingKeys renders each 10xx finding as "code file package platform".
func miseFindingKeys(findings []opaengine.Finding) []string {
	out := []string{}
	for _, f := range findings {
		if len(f.Code) != len("ISSUE-1001") || f.Code[:7] != "ISSUE-1" {
			continue
		}
		key := f.Code + " " + f.File
		if pkg, ok := f.Data["package"].(string); ok {
			key += " " + pkg
		}
		if p, ok := f.Data["platform"].(string); ok {
			key += " " + p
		}
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func TestIssue1001_MiseLockfile(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	node := ir.MiseTool{Name: "node", Request: "24", Locked: locked("24.21.0", "core:node", [2]string{"linux-x64", "sha256:aa"})}
	cases := []struct {
		name string
		mise *ir.MiseScan
		cfg  map[string]any
		want []string
	}{
		{
			name: "a locked tool with checksums passes",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(node)}},
			cfg:  miseLockCfg(nil),
			want: []string{},
		},
		{
			name: "a config with tools and no lockfile is ISSUE-1001 only",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:     "mise.toml",
				Lockfile: ir.MiseLockfile{Path: "mise.lock"},
				Tools:    []ir.MiseTool{{Name: "node", Request: "24"}},
			}}},
			cfg:  miseLockCfg(nil),
			want: []string{"ISSUE-1001 mise.toml"},
		},
		{
			name: "a config without tools needs no lockfile",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{{Path: "mise.toml", Lockfile: ir.MiseLockfile{Path: "mise.lock"}}}},
			cfg:  miseLockCfg(nil),
			want: []string{},
		},
		{
			name: "lockfile = false is ISSUE-1002 only",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:             "mise.toml",
				Lockfile:         ir.MiseLockfile{Path: "mise.lock"},
				LockfileDisabled: true,
				Tools:            []ir.MiseTool{{Name: "node", Request: "24"}},
			}}},
			cfg:  miseLockCfg(nil),
			want: []string{"ISSUE-1002 mise.toml"},
		},
		{
			name: "a request with no matching entry is ISSUE-1003",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(node, ir.MiseTool{Name: "terraform", Request: "1.9.8"})}},
			cfg:  miseLockCfg(nil),
			want: []string{"ISSUE-1003 mise.toml terraform"},
		},
		{
			name: "a template request fails closed with ISSUE-1003",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(ir.MiseTool{
				Name: "go", Request: "{{ env.GO_VERSION }}", Unreadable: "the version is a template",
			})}},
			cfg:  miseLockCfg(nil),
			want: []string{"ISSUE-1003 mise.toml go"},
		},
		{
			name: "a format 0 lockfile fails closed with ISSUE-1003",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:     "mise.toml",
				Lockfile: ir.MiseLockfile{Path: "mise.lock", Present: true, Version: 0},
				Tools:    []ir.MiseTool{{Name: "node", Request: "24"}},
			}}},
			cfg:  miseLockCfg(nil),
			want: []string{"ISSUE-1003 mise.toml node"},
		},
		{
			name: "a download without checksum is ISSUE-1004",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(ir.MiseTool{
				Name: "jq", Request: "1.7.1",
				Locked: locked("1.7.1", "aqua:jqlang/jq", [2]string{"linux-x64", ""}, [2]string{"macos-arm64", "sha256:bb"}),
			})}},
			cfg:  miseLockCfg(nil),
			want: []string{"ISSUE-1004 mise.lock jq linux-x64"},
		},
		{
			name: "a binary-backend tool locked with no platform is ISSUE-1018",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(ir.MiseTool{
				Name: "jq", Request: "1.7.1", Locked: &ir.MiseLockEntry{Version: "1.7.1", Backend: "aqua:jqlang/jq"},
			})}},
			cfg:  miseLockCfg(nil),
			want: []string{"ISSUE-1018 mise.lock jq"},
		},
		{
			name: "a platform with neither url nor checksum is ISSUE-1018",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(ir.MiseTool{
				Name: "jq", Request: "1.7.1", Locked: &ir.MiseLockEntry{
					Version: "1.7.1", Backend: "aqua:jqlang/jq",
					Platforms: []ir.MiseLockPlatform{{Platform: "linux-x64"}},
				},
			})}},
			cfg:  miseLockCfg(nil),
			want: []string{"ISSUE-1018 mise.lock jq linux-x64"},
		},
		{
			name: "a backend that records no platform (npm, cargo, go) passes with none",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(ir.MiseTool{
				Name: "npm:prettier", Request: "3", Locked: &ir.MiseLockEntry{Version: "3.4.2", Backend: "npm:prettier"},
			})}},
			cfg:  miseLockCfg(nil),
			want: []string{},
		},
		{
			name: "missing download data passes when requireChecksums is off",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(ir.MiseTool{
				Name: "jq", Request: "1.7.1", Locked: &ir.MiseLockEntry{Version: "1.7.1", Backend: "aqua:jqlang/jq"},
			})}},
			cfg:  miseLockCfg(map[string]any{"requireChecksums": false}),
			want: []string{},
		},
		{
			name: "a committed mise local config is ISSUE-1019",
			mise: &ir.MiseScan{
				Configs:      []ir.MiseConfig{miseConfig(node)},
				LocalConfigs: []string{"mise.local.toml", "examples/mise.local.toml"},
			},
			cfg:  withExemptPaths(miseLockCfg(nil), "examples/**"),
			want: []string{"ISSUE-1019 mise.local.toml"},
		},
		{
			name: "a missing checksum passes when requireChecksums is off",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(ir.MiseTool{
				Name: "jq", Request: "1.7.1", Locked: locked("1.7.1", "aqua:jqlang/jq", [2]string{"linux-x64", ""}),
			})}},
			cfg:  miseLockCfg(map[string]any{"requireChecksums": false}),
			want: []string{},
		},
		{
			name: "a backend listed in requireProvenance without provenance is ISSUE-1006",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(node, ir.MiseTool{
				Name: "jq", Request: "1.7.1", Locked: locked("1.7.1", "aqua:jqlang/jq", [2]string{"linux-x64", "sha256:bb"}),
			})}},
			cfg:  miseLockCfg(map[string]any{"requireProvenance": []string{"aqua:*"}}),
			want: []string{"ISSUE-1006 mise.lock jq linux-x64"},
		},
		{
			name: "a backend listed in requireProvenance with provenance passes",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(ir.MiseTool{
				Name: "age", Request: "1.3.2", Locked: &ir.MiseLockEntry{
					Version: "1.3.2", Backend: "aqua:FiloSottile/age",
					Platforms: []ir.MiseLockPlatform{{
						Platform: "linux-x64", URL: "https://example.com/linux-x64", Checksum: "sha256:aa", Provenance: "github-attestations",
					}},
				},
			})}},
			cfg:  miseLockCfg(map[string]any{"requireProvenance": []string{"aqua:*"}}),
			want: []string{},
		},
		{
			name: "a provenance kind outside trustedProvenance is ISSUE-1005",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(ir.MiseTool{
				Name: "age", Request: "1.3.2", Locked: &ir.MiseLockEntry{
					Version: "1.3.2", Backend: "aqua:FiloSottile/age",
					Platforms: []ir.MiseLockPlatform{
						{Platform: "linux-x64", URL: "https://example.com/linux-x64", Checksum: "sha256:aa", Provenance: "minisign"},
						{Platform: "macos-arm64", URL: "https://example.com/macos-arm64", Checksum: "sha256:bb", Provenance: "slsa"},
					},
				},
			})}},
			cfg:  miseLockCfg(map[string]any{"trustedProvenance": []string{"slsa", "github-attestations"}}),
			want: []string{"ISSUE-1005 mise.lock age linux-x64"},
		},
		{
			name: "each untrusted kind of a platform that records several is ISSUE-1005",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(ir.MiseTool{
				Name: "age", Request: "1.3.2", Locked: &ir.MiseLockEntry{
					Version: "1.3.2", Backend: "aqua:FiloSottile/age",
					Platforms: []ir.MiseLockPlatform{
						{Platform: "linux-x64", URL: "https://example.com/linux-x64", Checksum: "sha256:aa", Provenance: "cosign,minisign,slsa"},
					},
				},
			})}},
			cfg:  miseLockCfg(map[string]any{"trustedProvenance": []string{"slsa"}}),
			want: []string{"ISSUE-1005 mise.lock age linux-x64", "ISSUE-1005 mise.lock age linux-x64"},
		},
		{
			name: "an empty trustedProvenance trusts no kind",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(ir.MiseTool{
				Name: "age", Request: "1.3.2", Locked: &ir.MiseLockEntry{
					Version: "1.3.2", Backend: "aqua:FiloSottile/age",
					Platforms: []ir.MiseLockPlatform{
						{Platform: "linux-x64", URL: "https://example.com/linux-x64", Checksum: "sha256:aa", Provenance: "slsa"},
					},
				},
			})}},
			cfg:  miseLockCfg(map[string]any{"trustedProvenance": []string{}}),
			want: []string{"ISSUE-1005 mise.lock age linux-x64"},
		},
		{
			name: "an unquoted numeric version fails closed with ISSUE-1003",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(ir.MiseTool{
				Name: "node", Request: "24", Unreadable: "the version is not a quoted string, which mise rejects",
			})}},
			cfg:  miseLockCfg(nil),
			want: []string{"ISSUE-1003 mise.toml node"},
		},
		{
			name: "a required platform that is not locked is ISSUE-1007",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(node, ir.MiseTool{
				Name: "npm:prettier", Request: "3", Locked: &ir.MiseLockEntry{Version: "3.3.3", Backend: "npm:prettier"},
			})}},
			cfg:  miseLockCfg(map[string]any{"requiredPlatforms": []string{"linux-x64", "linux-arm64"}}),
			want: []string{"ISSUE-1007 mise.lock node linux-arm64"},
		},
		{
			name: "a lockfile older than minimumLockfileVersion is ISSUE-1008",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:     "mise.toml",
				Lockfile: ir.MiseLockfile{Path: "mise.lock", Present: true, Version: 1},
				Tools:    []ir.MiseTool{node},
			}}},
			cfg:  miseLockCfg(map[string]any{"minimumLockfileVersion": 4}),
			want: []string{"ISSUE-1008 mise.lock"},
		},
		{
			name: "a tool only in .tool-versions is ISSUE-1009",
			mise: &ir.MiseScan{
				Configs:      []ir.MiseConfig{miseConfig(node)},
				ToolVersions: []ir.MiseToolVersionsEntry{{Path: ".tool-versions", Name: "python"}},
			},
			cfg:  miseLockCfg(nil),
			want: []string{"ISSUE-1009 .tool-versions python"},
		},
		{
			name: "exempted tools are not judged by any check",
			mise: &ir.MiseScan{
				Configs:      []ir.MiseConfig{miseConfig(ir.MiseTool{Name: "aqua:my-org/tool", Request: "1"})},
				ToolVersions: []ir.MiseToolVersionsEntry{{Path: ".tool-versions", Name: "python"}},
			},
			cfg:  miseLockCfg(nil, "aqua:my-org/*", "python"),
			want: []string{},
		},
		{
			name: "the lockfile check abstains when its block is absent",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:     "mise.toml",
				Lockfile: ir.MiseLockfile{Path: "mise.lock"},
				Tools:    []ir.MiseTool{{Name: "node", Request: "24"}},
			}}},
			cfg: map[string]any{"mise-en-place": map[string]any{
				"mise": map[string]any{"exemptPackages": []string{}},
			}},
			want: []string{},
		},
		{
			name: "a subproject whose lockfile is unknown is not judged for ISSUE-1001 or ISSUE-1003",
			mise: &ir.MiseScan{
				Configs: []ir.MiseConfig{
					{
						Path:            "svc/mise.toml",
						Lockfile:        ir.MiseLockfile{Path: "svc/mise.lock"},
						LockfileUnknown: true,
						Tools:           []ir.MiseTool{{Name: "go", Request: "1.25"}},
					},
					{
						Path:            "api/mise.toml",
						Lockfile:        ir.MiseLockfile{Path: "api/mise.lock", Present: true, Version: 5},
						LockfileUnknown: true,
						Tools:           []ir.MiseTool{{Name: "go", Request: "1.25"}},
					},
				},
			},
			cfg:  miseLockCfg(nil),
			want: []string{},
		},
		{
			name: "a subproject that inherits lockfile = false is covered by the parent's ISSUE-1002",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{
				{Path: "mise.toml", Lockfile: ir.MiseLockfile{Path: "mise.lock"}, LockfileDisabled: true},
				{
					Path: "svc/mise.toml", Lockfile: ir.MiseLockfile{Path: "svc/mise.lock"},
					LockfileDisabled: true, LockfileDisabledBy: "mise.toml",
					Tools: []ir.MiseTool{{Name: "node", Request: "24"}},
				},
			}},
			cfg:  miseLockCfg(nil),
			want: []string{"ISSUE-1002 mise.toml"},
		},
		{
			name: "a subproject that inherits lockfile = false from an exempt config is ISSUE-1002 itself",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{
				{Path: "tools/mise.toml", Lockfile: ir.MiseLockfile{Path: "tools/mise.lock"}, LockfileDisabled: true},
				{
					Path: "tools/svc/mise.toml", Lockfile: ir.MiseLockfile{Path: "tools/svc/mise.lock"},
					LockfileDisabled: true, LockfileDisabledBy: "tools/mise.toml",
					Tools: []ir.MiseTool{{Name: "node", Request: "24"}},
				},
			}},
			cfg:  withExemptPaths(miseLockCfg(nil), "tools/mise.toml"),
			want: []string{"ISSUE-1002 tools/svc/mise.toml"},
		},
		{
			name: "a config with lockfiles off is ISSUE-1002 alone, its committed lockfile is not judged",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:             "mise.toml",
				Lockfile:         ir.MiseLockfile{Path: "mise.lock", Present: true, Version: 3},
				LockfileDisabled: true,
				Tools: []ir.MiseTool{{
					Name: "jq", Request: "1.7.1", Locked: locked("1.7.1", "aqua:jqlang/jq", [2]string{"linux-x64", ""}),
				}},
			}}},
			cfg: miseLockCfg(map[string]any{
				"requireProvenance":      []string{"aqua:*"},
				"requiredPlatforms":      []string{"linux-x64", "macos-arm64"},
				"minimumLockfileVersion": 5,
			}),
			want: []string{"ISSUE-1002 mise.toml"},
		},
		{
			name: "a config whose lockfile is unknown is not judged for ISSUE-1004 to ISSUE-1008",
			mise: &ir.MiseScan{
				Configs: []ir.MiseConfig{{
					Path:            "svc/mise.toml",
					Lockfile:        ir.MiseLockfile{Path: "svc/mise.lock", Present: true, Version: 3},
					LockfileUnknown: true,
					Tools: []ir.MiseTool{{
						Name: "jq", Request: "1.7.1", Locked: locked("1.7.1", "aqua:jqlang/jq", [2]string{"linux-x64", ""}),
					}},
				}},
			},
			cfg: miseLockCfg(map[string]any{
				"requireProvenance":      []string{"aqua:*"},
				"requiredPlatforms":      []string{"linux-x64", "macos-arm64"},
				"minimumLockfileVersion": 5,
			}),
			want: []string{},
		},
		{
			name: "exemptPaths skips configs and .tool-versions under the path",
			mise: &ir.MiseScan{
				Configs: []ir.MiseConfig{
					{
						Path:     "examples/basic/mise.toml",
						Lockfile: ir.MiseLockfile{Path: "examples/basic/mise.lock"},
						Tools:    []ir.MiseTool{{Name: "node", Request: "24"}},
					},
					{
						Path:     "mise.toml",
						Lockfile: ir.MiseLockfile{Path: "mise.lock"},
						Tools:    []ir.MiseTool{{Name: "node", Request: "24"}},
					},
				},
				ToolVersions: []ir.MiseToolVersionsEntry{{Path: "examples/basic/.tool-versions", Name: "python"}},
			},
			cfg:  withExemptPaths(miseLockCfg(nil), "examples/**"),
			want: []string{"ISSUE-1001 mise.toml"},
		},
		{
			name: "an exemptPaths glob does not cross directories with a single star",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:     "examples/basic/mise.toml",
				Lockfile: ir.MiseLockfile{Path: "examples/basic/mise.lock"},
				Tools:    []ir.MiseTool{{Name: "node", Request: "24"}},
			}}},
			cfg:  withExemptPaths(miseLockCfg(nil), "examples/*"),
			want: []string{"ISSUE-1001 examples/basic/mise.toml"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := &ir.NormalizedPipeline{Provider: ir.ProviderGitLab, ProjectPath: "g/p", Mise: tc.mise}
			findings, err := evaluateStrict(engine, context.Background(), p, tc.cfg)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			if got := miseFindingKeys(findings); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("findings = %v, want %v", got, tc.want)
			}
		})
	}
}
