package policies_test

import (
	"context"
	"reflect"
	"testing"

	"github.com/getplumber/plumber/internal/ir"
	"github.com/getplumber/plumber/policies"

	opaengine "github.com/getplumber/plumber/internal/engine/opa"
)

// misePresenceCfg is the Rego config of mise-en-place with only
// `required` set, plus exemptPaths.
func misePresenceCfg(required bool, exemptPaths ...string) map[string]any {
	if exemptPaths == nil {
		exemptPaths = []string{}
	}
	return map[string]any{
		"mise-en-place": map[string]any{
			"mise": map[string]any{
				"required":       required,
				"exemptPackages": []string{},
				"exemptPaths":    exemptPaths,
			},
		},
	}
}

func TestIssue1010_MisePresence(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	cfg := ir.MiseConfig{Path: "mise.toml", Lockfile: ir.MiseLockfile{Path: "mise.lock"}}
	cases := []struct {
		name string
		mise *ir.MiseScan
		cfg  map[string]any
		want []string
	}{
		{
			name: "a repository with no mise config is ISSUE-1010 when mise is required",
			mise: &ir.MiseScan{},
			cfg:  misePresenceCfg(true),
			want: []string{"ISSUE-1010 mise.toml"},
		},
		{
			name: "a .tool-versions file alone does not count as mise",
			mise: &ir.MiseScan{ToolVersions: []ir.MiseToolVersionsEntry{{Path: ".tool-versions", Name: "node"}}},
			cfg:  misePresenceCfg(true),
			want: []string{"ISSUE-1010 mise.toml"},
		},
		{
			name: "a config under exemptPaths does not count as mise",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{{Path: "examples/mise.toml"}}},
			cfg:  misePresenceCfg(true, "examples/**"),
			want: []string{"ISSUE-1010 mise.toml"},
		},
		{
			name: "a committed mise config passes",
			mise: &ir.MiseScan{Configs: []ir.MiseConfig{cfg}},
			cfg:  misePresenceCfg(true),
			want: []string{},
		},
		{
			name: "no mise config passes when mise is not required",
			mise: &ir.MiseScan{},
			cfg:  misePresenceCfg(false),
			want: []string{},
		},
		{
			name: "a run whose mise files were not read is not judged",
			mise: nil,
			cfg:  misePresenceCfg(true),
			want: []string{},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := &ir.NormalizedPipeline{Provider: ir.ProviderGitHub, ProjectPath: "o/r", Mise: tc.mise}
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
