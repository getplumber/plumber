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

// miseSourcesCfg is the Rego config of mise-en-place with only the mise
// sources check on: trustedTools, no trusted replacement or option, and
// trustedRegistries absent (not checked).
func miseSourcesCfg(trustedTools []string, exempt ...string) map[string]any {
	if exempt == nil {
		exempt = []string{}
	}
	return map[string]any{
		"mise-en-place": map[string]any{
			"mise": map[string]any{
				"sources": map[string]any{
					"trustedTools":       trustedTools,
					"trustedReplacement": []string{},
					"trustedOptions":     []string{},
				},
				"exemptPackages": exempt,
				"exemptPaths":    []string{},
			},
		},
	}
}

// withSources sets one key of the sources block of a config built by
// miseSourcesCfg.
func withSources(cfg map[string]any, key string, value []string) map[string]any {
	cfg["mise-en-place"].(map[string]any)["mise"].(map[string]any)["sources"].(map[string]any)[key] = value
	return cfg
}

// withLockfileCheck turns the mise lockfile check on in a config built by
// miseSourcesCfg.
func withLockfileCheck(cfg map[string]any) map[string]any {
	cfg["mise-en-place"].(map[string]any)["mise"].(map[string]any)["lockfile"] = map[string]any{
		"requireChecksums": true, "requireProvenance": []string{}, "requiredPlatforms": []string{},
		"trustedProvenance": []string{"slsa", "github-attestations", "cosign", "minisign"},
	}
	return cfg
}

// miseSourceKeys renders each finding as "code file" followed by the
// fields that name what it is about.
func miseSourceKeys(findings []opaengine.Finding) []string {
	out := []string{}
	for _, f := range findings {
		switch f.Code {
		case "ISSUE-1001", "ISSUE-1002", "ISSUE-1003", "ISSUE-1009", "ISSUE-1013", "ISSUE-1014", "ISSUE-1015", "ISSUE-1016":
		default:
			continue
		}
		key := f.Code + " " + f.File
		for _, field := range []string{"package", "source", "platform", "setting", "option", "value"} {
			if v, ok := f.Data[field].(string); ok {
				key += " " + v
			}
		}
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func TestIssue1013_MiseSources(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	trusted := []string{"core:*", "aqua:*", "github:my-org/*"}
	tool := func(name string) ir.MiseTool { return ir.MiseTool{Name: name, Request: "1"} }
	lockedTo := func(name, backend string) ir.MiseTool {
		return ir.MiseTool{Name: name, Request: "1", Locked: &ir.MiseLockEntry{Version: "1.0.0", Backend: backend}}
	}
	lockedFrom := func(name, backend string, urls ...[2]string) ir.MiseTool {
		t := lockedTo(name, backend)
		for _, u := range urls {
			t.Locked.Platforms = append(t.Locked.Platforms, ir.MiseLockPlatform{Platform: u[0], URL: u[1], Checksum: "sha256:aa"})
		}
		return t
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
			name: "trusted tools pass, named by the key or by the lock entry",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(
				tool("aqua:jqlang/jq"), tool("github:my-org/cli"), lockedTo("node", "core:node"), lockedTo("terraform", "aqua:hashicorp/terraform"),
			)}},
			cfg:  miseSourcesCfg(trusted),
			want: []string{},
		},
		{
			name: "a tool outside trustedTools is ISSUE-1013",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(tool("github:someone/tool"), tool("ubi:someone/other"))}},
			cfg:  miseSourcesCfg(trusted),
			want: []string{
				"ISSUE-1013 mise.toml github:someone/tool github:someone/tool",
				"ISSUE-1013 mise.toml ubi:someone/other ubi:someone/other",
			},
		},
		{
			name: "a shorthand takes its lock entry's backend, options stripped",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(lockedTo("tool", "ubi:someone/tool[exe=tool]"))}},
			cfg:  miseSourcesCfg(trusted),
			want: []string{"ISSUE-1013 mise.toml tool ubi:someone/tool"},
		},
		{
			name: "a shorthand with no lock entry fails closed",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(tool("terraform"))}},
			cfg:  miseSourcesCfg(trusted),
			want: []string{"ISSUE-1013 mise.toml terraform"},
		},
		{
			name: "with the lockfile check on, a shorthand with no lock entry is ISSUE-1003 alone",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(tool("terraform"))}},
			cfg:  withLockfileCheck(miseSourcesCfg(trusted)),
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
			cfg:  withLockfileCheck(miseSourcesCfg(trusted)),
			want: []string{"ISSUE-1002 mise.toml", "ISSUE-1013 mise.toml terraform"},
		},
		{
			name: "tools match case-insensitively",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(tool("github:My-Org/CLI"))}},
			cfg:  miseSourcesCfg(trusted),
			want: []string{},
		},
		{
			name: "exemptPackages skips a tool",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(tool("github:someone/tool"), tool("terraform"))}},
			cfg:  miseSourcesCfg(trusted, "github:someone/*", "terraform"),
			want: []string{},
		},
		{
			name: "exemptPaths skips a config and its settings",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:           "examples/a/mise.toml",
				Tools:          []ir.MiseTool{tool("github:someone/tool")},
				SourceSettings: []ir.MiseSetting{{Name: "url_replacements", Value: "https://mirror.example.com/"}},
			}}},
			cfg:  withExemptPaths(miseSourcesCfg(trusted), "examples/**"),
			want: []string{},
		},
		{
			name: "trustedRegistries absent: locked URLs are not checked",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(
				lockedFrom("jq", "aqua:jqlang/jq", [2]string{"linux-x64", "https://evil.example/jq"}),
			)}},
			cfg:  miseSourcesCfg(trusted),
			want: []string{},
		},
		{
			name: "a locked URL outside trustedRegistries is ISSUE-1014, one per platform",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(lockedFrom("jq", "aqua:jqlang/jq",
				[2]string{"linux-x64", "https://github.com/jqlang/jq/releases/download/jq-1.7.1/jq-linux-amd64"},
				[2]string{"macos-arm64", "https://evil.example/jq"},
			))}},
			cfg:  withSources(miseSourcesCfg(trusted), "trustedRegistries", []string{"https://GitHub.com/*"}),
			want: []string{"ISSUE-1014 mise.lock jq macos-arm64 https://evil.example/jq"},
		},
		{
			name: "an empty trustedRegistries trusts no URL",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(lockedFrom("node", "core:node", [2]string{"linux-x64", "https://nodejs.org/dist/node.tgz"}))}},
			cfg:  withSources(miseSourcesCfg(trusted), "trustedRegistries", []string{}),
			want: []string{"ISSUE-1014 mise.lock node linux-x64 https://nodejs.org/dist/node.tgz"},
		},
		{
			name: "a tool that is not trusted is ISSUE-1013 alone, its URLs are not judged",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(lockedFrom("tool", "ubi:someone/tool", [2]string{"linux-x64", "https://evil.example/t"}))}},
			cfg:  withSources(miseSourcesCfg(trusted), "trustedRegistries", []string{}),
			want: []string{"ISSUE-1013 mise.toml tool ubi:someone/tool"},
		},
		{
			name: "configs sharing a lockfile give one ISSUE-1014 per entry and platform",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{
				miseConfig(lockedFrom("jq", "aqua:jqlang/jq", [2]string{"linux-x64", "https://evil.example/jq"})),
				{Path: ".mise.toml", Lockfile: ir.MiseLockfile{Path: "mise.lock", Present: true, Version: 5}, Tools: []ir.MiseTool{lockedFrom("jq", "aqua:jqlang/jq", [2]string{"linux-x64", "https://evil.example/jq"})}},
			}},
			cfg:  withSources(miseSourcesCfg(trusted), "trustedRegistries", []string{}),
			want: []string{"ISSUE-1014 mise.lock jq linux-x64 https://evil.example/jq"},
		},
		{
			name: "a url_replacements target outside trustedReplacement is ISSUE-1015",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path: "mise.toml",
				SourceSettings: []ir.MiseSetting{
					{Name: "url_replacements", Value: "https://GitHub.com/My-Org/mirror/"},
					{Name: "url_replacements", Value: "https://hashicorp-mirror.example.com/"},
				},
			}}},
			cfg:  withSources(miseSourcesCfg(trusted), "trustedReplacement", []string{"https://github.com/my-org/*"}),
			want: []string{"ISSUE-1015 mise.toml url_replacements https://hashicorp-mirror.example.com/"},
		},
		{
			name: "a URL option on a trusted tool is ISSUE-1016",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(
				withOpts(tool("github:my-org/cli"), apiURL, ir.MiseToolOption{Name: "platforms.linux-x64.url", Value: "https://example.com/cli"}),
			)}},
			cfg: miseSourcesCfg(trusted),
			want: []string{
				"ISSUE-1016 mise.toml github:my-org/cli api_url https://ghe.example.com/api/v3",
				"ISSUE-1016 mise.toml github:my-org/cli platforms.linux-x64.url https://example.com/cli",
			},
		},
		{
			name: "a URL option on a tool that is not trusted is ISSUE-1013 alone",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(withOpts(tool("github:someone/tool"), apiURL))}},
			cfg:  miseSourcesCfg(trusted),
			want: []string{"ISSUE-1013 mise.toml github:someone/tool github:someone/tool"},
		},
		{
			name: "an option URL inside trustedOptions passes, case-insensitively",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(
				withOpts(tool("github:my-org/cli"), ir.MiseToolOption{Name: "api_url", Value: "https://GHE.corp.example/api/v3"}),
				withOpts(tool("http:internal"), ir.MiseToolOption{Name: "url", Value: "https://downloads.corp.example/tool.tgz"}),
			)}},
			cfg:  withSources(miseSourcesCfg([]string{"github:my-org/*", "http:*"}), "trustedOptions", []string{"https://ghe.corp.example/*", "https://downloads.corp.example/*"}),
			want: []string{},
		},
		{
			name: "an index URL from pipx_args is judged alone, so a trusted one passes",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(
				withOpts(tool("pipx:black"), ir.MiseToolOption{Name: "uvx_args", Value: "https://pypi.corp.example/simple"}),
				withOpts(tool("pipx:ruff"), ir.MiseToolOption{Name: "pipx_args", Value: "https://evil.example/simple"}),
			)}},
			cfg:  withSources(miseSourcesCfg([]string{"pipx:*"}), "trustedOptions", []string{"https://pypi.corp.example/*"}),
			want: []string{"ISSUE-1016 mise.toml pipx:ruff pipx_args https://evil.example/simple"},
		},
		{
			name: "a lock entry that records no backend fails closed, even with the lockfile check on",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(ir.MiseTool{
				Name: "terraform", Request: "1", Locked: &ir.MiseLockEntry{Version: "1.0.0"},
			})}},
			cfg:  withLockfileCheck(miseSourcesCfg(trusted)),
			want: []string{"ISSUE-1013 mise.toml terraform"},
		},
		{
			name: "with the lockfile check on, a missing lockfile is ISSUE-1001 alone",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:     "mise.toml",
				Lockfile: ir.MiseLockfile{Path: "mise.lock"},
				Tools:    []ir.MiseTool{tool("terraform")},
			}}},
			cfg:  withLockfileCheck(miseSourcesCfg(trusted)),
			want: []string{"ISSUE-1001 mise.toml"},
		},
		{
			// The root config is exempt and unreadable, so the lockfile check
			// does not judge svc/: this check reports the untraced tool.
			name: "with the lockfile check on, a subproject whose lockfile is unknown is ISSUE-1013 for an untraced shorthand",
			mise: &ir.MiseScan{
				Configs: []ir.MiseConfig{{
					Path:            "svc/mise.toml",
					Lockfile:        ir.MiseLockfile{Path: "svc/mise.lock"},
					LockfileUnknown: true,
					Tools:           []ir.MiseTool{tool("terraform")},
				}},
			},
			cfg:  withLockfileCheck(miseSourcesCfg(trusted)),
			want: []string{"ISSUE-1013 svc/mise.toml terraform"},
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
			cfg: withLockfileCheck(miseSourcesCfg(trusted)),
			want: []string{
				"ISSUE-1013 mise.local.toml github:evil/x github:evil/x",
				"ISSUE-1013 mise.local.toml terraform",
				"ISSUE-1015 mise.local.toml url_replacements https://evil.example/",
			},
		},
		{
			name: ".tool-versions is not judged by the sources check",
			mise: &ir.MiseScan{ToolVersions: []ir.MiseToolVersionsEntry{
				{Path: ".tool-versions", Name: "github:evil-org/tool"},
				{Path: ".tool-versions", Name: "shellcheck"},
			}},
			cfg:  miseSourcesCfg(trusted),
			want: []string{},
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
