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

// miseSourcesCfg is the Rego config of mise-en-place with
// only the mise sources check on.
func miseSourcesCfg(sources, registries []string, exempt ...string) map[string]any {
	if exempt == nil {
		exempt = []string{}
	}
	return map[string]any{
		"mise-en-place": map[string]any{
			"mise": map[string]any{
				"sources":        map[string]any{"authorizedSources": sources, "authorizedRegistries": registries},
				"exemptPackages": exempt,
				"exemptPaths":    []string{},
			},
		},
	}
}

// withLockfileCheck turns the mise lockfile check on in a config built by
// miseSourcesCfg.
func withLockfileCheck(cfg map[string]any) map[string]any {
	cfg["mise-en-place"].(map[string]any)["mise"].(map[string]any)["lockfile"] = map[string]any{
		"requireChecksums": true, "requireProvenance": []string{}, "requiredPlatforms": []string{},
	}
	return cfg
}

// miseSourceKeys renders each finding as "code file" followed by the
// fields that name what it is about.
func miseSourceKeys(findings []opaengine.Finding) []string {
	out := []string{}
	for _, f := range findings {
		switch f.Code {
		case "ISSUE-1001", "ISSUE-1002", "ISSUE-1003", "ISSUE-1009", "ISSUE-1021", "ISSUE-1022", "ISSUE-1023":
		default:
			continue
		}
		key := f.Code + " " + f.File
		for _, field := range []string{"package", "source", "setting", "option", "value"} {
			if v, ok := f.Data[field].(string); ok {
				key += " " + v
			}
		}
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func TestIssue1021_MiseSources(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	authorized := []string{"core:*", "aqua:*", "github:my-org/*"}
	none := []string{}
	tool := func(name string) ir.MiseTool { return ir.MiseTool{Name: name, Request: "1"} }
	lockedTo := func(name, backend string) ir.MiseTool {
		return ir.MiseTool{Name: name, Request: "1", Locked: &ir.MiseLockEntry{Version: "1.0.0", Backend: backend}}
	}
	withOpts := func(t ir.MiseTool, opts ...ir.MiseToolOption) ir.MiseTool {
		t.SourceOptions = opts
		return t
	}
	apiURL := ir.MiseToolOption{Name: "api_url", Value: "https://ghe.example.com/api/v3"}
	cases := []struct {
		name string
		mise *ir.MiseScan
		cfg  map[string]any
		want []string
	}{
		{
			name: "authorized backends pass, from the key or from the lock entry",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(
				tool("aqua:jqlang/jq"), tool("github:my-org/cli"), lockedTo("node", "core:node"), lockedTo("terraform", "aqua:hashicorp/terraform"),
			)}},
			cfg:  miseSourcesCfg(authorized, none),
			want: []string{},
		},
		{
			name: "an unauthorized backend in the key is ISSUE-1021",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(tool("github:someone/tool"), tool("ubi:someone/other"))}},
			cfg:  miseSourcesCfg(authorized, none),
			want: []string{
				"ISSUE-1021 mise.toml github:someone/tool github:someone/tool",
				"ISSUE-1021 mise.toml ubi:someone/other ubi:someone/other",
			},
		},
		{
			name: "a shorthand takes its lock entry's backend, options stripped",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(lockedTo("tool", "ubi:someone/tool[exe=tool]"))}},
			cfg:  miseSourcesCfg(authorized, none),
			want: []string{"ISSUE-1021 mise.toml tool ubi:someone/tool"},
		},
		{
			name: "a shorthand with no lock entry fails closed",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(tool("terraform"))}},
			cfg:  miseSourcesCfg(authorized, none),
			want: []string{"ISSUE-1021 mise.toml terraform"},
		},
		{
			name: "with the lockfile check on, a shorthand with no lock entry is ISSUE-1003 alone",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(tool("terraform"))}},
			cfg:  withLockfileCheck(miseSourcesCfg(authorized, none)),
			want: []string{"ISSUE-1003 mise.toml terraform"},
		},
		{
			name: "with lockfiles turned off in the config, the shorthand fails closed again",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:             "mise.toml",
				Lockfile:         ir.MiseLockfile{Path: "mise.lock"},
				LockfileDisabled: true,
				Tools:            []ir.MiseTool{tool("terraform")},
			}}},
			cfg:  withLockfileCheck(miseSourcesCfg(authorized, none)),
			want: []string{"ISSUE-1002 mise.toml", "ISSUE-1021 mise.toml terraform"},
		},
		{
			name: "sources match case-insensitively",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(tool("github:My-Org/CLI"))}},
			cfg:  miseSourcesCfg(authorized, none),
			want: []string{},
		},
		{
			name: "exemptPackages skips a tool",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(tool("github:someone/tool"), tool("terraform"))}},
			cfg:  miseSourcesCfg(authorized, none, "github:someone/*", "terraform"),
			want: []string{},
		},
		{
			name: "exemptPaths skips a config and its settings",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:           "examples/a/mise.toml",
				Tools:          []ir.MiseTool{tool("github:someone/tool")},
				SourceSettings: []ir.MiseSetting{{Name: "url_replacements", Value: "https://mirror.example.com/"}},
			}}},
			cfg:  withExemptPaths(miseSourcesCfg(authorized, none), "examples/**"),
			want: []string{},
		},
		{
			name: "every redirecting setting outside authorizedRegistries is ISSUE-1022",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path: "mise.toml",
				SourceSettings: []ir.MiseSetting{
					{Name: "aqua.registries", Value: "https://github.com/my-org/aqua-registry"},
					{Name: "aqua.registries", Value: "registry.yaml"},
					{Name: "node.mirror_url", Value: "https://node-mirror.example.com/"},
					{Name: "url_replacements", Value: "https://hashicorp-mirror.example.com/"},
				},
			}}},
			cfg: miseSourcesCfg(authorized, []string{"https://github.com/my-org/*"}),
			want: []string{
				"ISSUE-1022 mise.toml aqua.registries registry.yaml",
				"ISSUE-1022 mise.toml node.mirror_url https://node-mirror.example.com/",
				"ISSUE-1022 mise.toml url_replacements https://hashicorp-mirror.example.com/",
			},
		},
		{
			name: "a source option on an authorized backend is ISSUE-1023",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(
				withOpts(tool("github:my-org/cli"), apiURL, ir.MiseToolOption{Name: "platforms.linux-x64.url", Value: "https://example.com/cli"}),
			)}},
			cfg: miseSourcesCfg(authorized, none),
			want: []string{
				"ISSUE-1023 mise.toml github:my-org/cli api_url https://ghe.example.com/api/v3",
				"ISSUE-1023 mise.toml github:my-org/cli platforms.linux-x64.url https://example.com/cli",
			},
		},
		{
			name: "a source option on an unauthorized backend is ISSUE-1021 alone",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(withOpts(tool("github:someone/tool"), apiURL))}},
			cfg:  miseSourcesCfg(authorized, none),
			want: []string{"ISSUE-1021 mise.toml github:someone/tool github:someone/tool"},
		},
		{
			name: "an option URL inside authorizedRegistries passes, case-insensitively",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(
				withOpts(tool("github:my-org/cli"), ir.MiseToolOption{Name: "api_url", Value: "https://GHE.corp.example/api/v3"}),
				withOpts(tool("http:internal"), ir.MiseToolOption{Name: "url", Value: "https://downloads.corp.example/tool.tgz"}),
			)}},
			cfg:  miseSourcesCfg([]string{"github:my-org/*", "http:*"}, []string{"https://ghe.corp.example/*", "https://downloads.corp.example/*"}),
			want: []string{},
		},
		{
			name: "a setting inside authorizedRegistries passes, case-insensitively",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:           "mise.toml",
				SourceSettings: []ir.MiseSetting{{Name: "url_replacements", Value: "https://GitHub.com/My-Org/mirror/"}},
			}}},
			cfg:  miseSourcesCfg(authorized, []string{"https://github.com/my-org/*"}),
			want: []string{},
		},
		{
			name: "a lock entry that records no backend fails closed, even with the lockfile check on",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(ir.MiseTool{
				Name: "terraform", Request: "1", Locked: &ir.MiseLockEntry{Version: "1.0.0"},
			})}},
			cfg:  withLockfileCheck(miseSourcesCfg(authorized, none)),
			want: []string{"ISSUE-1021 mise.toml terraform"},
		},
		{
			name: "with the lockfile check on, a missing lockfile is ISSUE-1001 alone",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:     "mise.toml",
				Lockfile: ir.MiseLockfile{Path: "mise.lock"},
				Tools:    []ir.MiseTool{tool("terraform")},
			}}},
			cfg:  withLockfileCheck(miseSourcesCfg(authorized, none)),
			want: []string{"ISSUE-1001 mise.toml"},
		},
		{
			// The root config is exempt and unreadable, so the lockfile check
			// does not judge svc/: this check reports the untraced tool.
			name: "with the lockfile check on, a subproject whose lockfile is unknown is ISSUE-1021 for an untraced shorthand",
			mise: &ir.MiseScan{
				Configs: []ir.MiseConfig{{
					Path:            "svc/mise.toml",
					Lockfile:        ir.MiseLockfile{Path: "svc/mise.lock"},
					LockfileUnknown: true,
					Tools:           []ir.MiseTool{tool("terraform")},
				}},
			},
			cfg:  withLockfileCheck(miseSourcesCfg(authorized, none)),
			want: []string{"ISSUE-1021 svc/mise.toml terraform"},
		},
		{
			name: "a local config is judged for sources, never by the lockfile check",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:           "mise.local.toml",
				Lockfile:       ir.MiseLockfile{Path: "mise.local.lock"},
				Local:          true,
				Tools:          []ir.MiseTool{tool("github:evil/x"), tool("terraform")},
				SourceSettings: []ir.MiseSetting{{Name: "url_replacements", Value: "https://evil.example/"}},
			}}},
			cfg: withLockfileCheck(miseSourcesCfg(authorized, none)),
			want: []string{
				"ISSUE-1021 mise.local.toml github:evil/x github:evil/x",
				"ISSUE-1021 mise.local.toml terraform",
				"ISSUE-1022 mise.local.toml url_replacements https://evil.example/",
			},
		},
		{
			name: ".tool-versions: a backend key is judged, a shorthand fails closed without the lockfile check",
			mise: &ir.MiseScan{ToolVersions: []ir.MiseToolVersionsEntry{
				{Path: ".tool-versions", Name: "github:evil-org/tool"},
				{Path: ".tool-versions", Name: "aqua:jqlang/jq"},
				{Path: ".tool-versions", Name: "shellcheck"},
			}},
			cfg: miseSourcesCfg(authorized, none),
			want: []string{
				"ISSUE-1021 .tool-versions github:evil-org/tool github:evil-org/tool",
				"ISSUE-1021 .tool-versions shellcheck",
			},
		},
		{
			name: ".tool-versions: with the lockfile check on, a shorthand is ISSUE-1009 alone",
			mise: &ir.MiseScan{ToolVersions: []ir.MiseToolVersionsEntry{{Path: ".tool-versions", Name: "shellcheck"}}},
			cfg:  withLockfileCheck(miseSourcesCfg(authorized, none)),
			want: []string{"ISSUE-1009 .tool-versions shellcheck"},
		},
		{
			name: "the sources check abstains when its block is absent",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:           "mise.toml",
				Tools:          []ir.MiseTool{withOpts(tool("github:someone/tool"), apiURL)},
				SourceSettings: []ir.MiseSetting{{Name: "url_replacements", Value: "https://mirror.example.com/"}},
			}}},
			cfg: map[string]any{"mise-en-place": map[string]any{
				"mise": map[string]any{"exemptPackages": []string{}},
			}},
			want: []string{},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := &ir.NormalizedPipeline{Provider: ir.ProviderGitLab, ProjectPath: "g/p", Mise: tc.mise}
			findings, err := evaluateStrict(engine, context.Background(), p, tc.cfg)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			if got := miseSourceKeys(findings); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("findings = %v, want %v", got, tc.want)
			}
		})
	}
}
