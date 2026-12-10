package policies_test

import (
	"context"
	"reflect"
	"sort"
	"testing"

	"github.com/getplumber/plumber/configuration"
	"github.com/getplumber/plumber/internal/ir"
	"github.com/getplumber/plumber/policies"

	opaengine "github.com/getplumber/plumber/internal/engine/opa"
)

// shippedForbiddenVersions returns the forbiddenVersions list of
// plumber:default, so the cases below pin the shipped list: dropping a
// pattern from defaultConfig/.plumber.yaml fails them. mise ships
// disabled, with the versions block ready for `enabled: true`.
func shippedForbiddenVersions(t *testing.T) []string {
	t.Helper()
	pc, _, _, err := configuration.LoadPlumberConfigFromBytes([]byte("extends: plumber:default\nversion: \"2.0\"\n"), "test")
	if err != nil {
		t.Fatalf("load plumber:default: %v", err)
	}
	if pc.Mise.IsEnabled() {
		t.Fatal("plumber:default turns mise on, want it shipped disabled")
	}
	if !pc.Mise.VersionsCheckEnabled() {
		t.Fatal("plumber:default does not ship the mise versions check block")
	}
	return pc.Mise.Versions.ForbiddenVersions
}

// miseVersionsCfg is the Rego config of mise-en-place with
// only the mise versions check on.
func miseVersionsCfg(forbidden []string, exempt ...string) map[string]any {
	if exempt == nil {
		exempt = []string{}
	}
	return map[string]any{
		"mise-en-place": map[string]any{
			"mise": map[string]any{
				"versions":       map[string]any{"forbiddenVersions": forbidden},
				"exemptPackages": exempt,
				"exemptPaths":    []string{},
			},
		},
	}
}

// miseVersionKeys renders each finding as "code file package request".
func miseVersionKeys(findings []opaengine.Finding) []string {
	out := []string{}
	for _, f := range findings {
		if f.Code != "ISSUE-1011" && f.Code != "ISSUE-1012" {
			continue
		}
		key := f.Code + " " + f.File
		if pkg, ok := f.Data["package"].(string); ok {
			key += " " + pkg
		}
		if req, ok := f.Data["request"].(string); ok {
			key += " " + req
		}
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func TestIssue1011_MiseVersions(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	tool := func(name, request string) ir.MiseTool { return ir.MiseTool{Name: name, Request: request} }
	defaultForbiddenVersions := shippedForbiddenVersions(t)
	cases := []struct {
		name string
		mise *ir.MiseScan
		cfg  map[string]any
		want []string
	}{
		{
			name: "exact versions, bare majors and git refs pass the default list",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(
				tool("terraform", "1.9.8"), tool("node", "24"), tool("neovim", "ref:3f2a9c1e5b7d4a8f0e6c2b1a9d8e7f6c5b4a3d2e"),
			)}},
			cfg:  miseVersionsCfg(defaultForbiddenVersions),
			want: []string{},
		},
		{
			name: "every pattern of the default list is forbidden",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(
				tool("a", "latest"), tool("b", "lts"), tool("c", "lts/iron"), tool("d", "lts-iron"),
				tool("e", "stable"), tool("f", "nightly"), tool("g", "beta"), tool("h", "branch:dev"),
				tool("i", "path:/opt/x"), tool("j", "system"), tool("k", "sub-1:latest"), tool("l", "prefix:1.2"),
			)}},
			cfg: miseVersionsCfg(defaultForbiddenVersions),
			want: []string{
				"ISSUE-1011 mise.toml a latest", "ISSUE-1011 mise.toml b lts", "ISSUE-1011 mise.toml c lts/iron",
				"ISSUE-1011 mise.toml d lts-iron", "ISSUE-1011 mise.toml e stable", "ISSUE-1011 mise.toml f nightly",
				"ISSUE-1011 mise.toml g beta", "ISSUE-1011 mise.toml h branch:dev", "ISSUE-1011 mise.toml i path:/opt/x",
				"ISSUE-1011 mise.toml j system", "ISSUE-1011 mise.toml k sub-1:latest", "ISSUE-1011 mise.toml l prefix:1.2",
			},
		},
		{
			name: "a request matching two patterns is one finding",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(tool("node", "latest"))}},
			cfg:  miseVersionsCfg([]string{"latest", "lat*"}),
			want: []string{"ISSUE-1011 mise.toml node latest"},
		},
		{
			name: "a tool with two forbidden versions is two findings",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(tool("python", "latest"), tool("python", "system"))}},
			cfg:  miseVersionsCfg(defaultForbiddenVersions),
			want: []string{"ISSUE-1011 mise.toml python latest", "ISSUE-1011 mise.toml python system"},
		},
		{
			name: "a template request fails closed with ISSUE-1012",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(ir.MiseTool{
				Name: "go", Request: "{{ env.GO_VERSION }}", Unreadable: "the version is a template",
			})}},
			cfg:  miseVersionsCfg(defaultForbiddenVersions),
			want: []string{"ISSUE-1012 mise.toml go {{ env.GO_VERSION }}"},
		},
		{
			name: "exemptPackages skips a tool",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(tool("aqua:my-org/cli", "latest"), tool("node", "lts"))}},
			cfg:  miseVersionsCfg(defaultForbiddenVersions, "aqua:my-org/*", "node"),
			want: []string{},
		},
		{
			name: "exemptPaths skips a config",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:  "examples/basic/mise.toml",
				Tools: []ir.MiseTool{tool("node", "latest")},
			}}},
			cfg:  withExemptPaths(miseVersionsCfg(defaultForbiddenVersions), "examples/**"),
			want: []string{},
		},
		{
			name: "a config with no lockfile is still judged",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:     "mise.toml",
				Lockfile: ir.MiseLockfile{Path: "mise.lock"},
				Tools:    []ir.MiseTool{tool("node", "latest")},
			}}},
			cfg:  miseVersionsCfg(defaultForbiddenVersions),
			want: []string{"ISSUE-1011 mise.toml node latest"},
		},
		{
			name: "a committed local config is judged",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{{
				Path:  "mise.local.toml",
				Local: true,
				Tools: []ir.MiseTool{tool("node", "latest")},
			}}},
			cfg:  miseVersionsCfg(defaultForbiddenVersions),
			want: []string{"ISSUE-1011 mise.local.toml node latest"},
		},
		{
			name: "an empty list passes every readable request but still fails closed with ISSUE-1012",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(
				tool("node", "latest"),
				ir.MiseTool{Name: "go", Request: "{{ env.X }}", Unreadable: "the version is a template"},
			)}},
			cfg:  miseVersionsCfg([]string{}),
			want: []string{"ISSUE-1012 mise.toml go {{ env.X }}"},
		},
		{
			name: "the versions check abstains when its block is absent",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{miseConfig(tool("node", "latest"))}},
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
			if got := miseVersionKeys(findings); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("findings = %v, want %v", got, tc.want)
			}
		})
	}
}
