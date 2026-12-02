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

// miseTasksCfg is the Rego config of mise-en-place with
// only the mise tasks check on, requiring groups (DNF).
func miseTasksCfg(groups ...[]string) map[string]any {
	anyGroups := make([]any, 0, len(groups))
	for _, g := range groups {
		inner := make([]any, 0, len(g))
		for _, e := range g {
			inner = append(inner, e)
		}
		anyGroups = append(anyGroups, inner)
	}
	return map[string]any{
		"mise-en-place": map[string]any{
			"mise": map[string]any{
				"tasks":          map[string]any{"requiredGroups": anyGroups},
				"exemptPackages": []string{},
				"exemptPaths":    []string{},
			},
		},
	}
}

// miseTaskFindings renders each ISSUE-1031 finding as
// "code file: message".
func miseTaskFindings(findings []opaengine.Finding) []string {
	out := []string{}
	for _, f := range findings {
		if f.Code != "ISSUE-1031" {
			continue
		}
		out = append(out, f.Code+" "+f.File+": "+f.Message)
	}
	sort.Strings(out)
	return out
}

func TestIssue1031_MiseTasks(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	task := func(name string, aliases ...string) ir.MiseTask {
		return ir.MiseTask{Name: name, Aliases: aliases, Source: "mise.toml"}
	}
	project := func(path string, tasks ...ir.MiseTask) ir.MiseProject {
		return ir.MiseProject{Path: path, Tasks: tasks}
	}
	cases := []struct {
		name string
		mise *ir.MiseScan
		cfg  map[string]any
		want []string
	}{
		{
			name: "a project with every required task passes",
			mise: &ir.MiseScan{Projects: []ir.MiseProject{project("mise.toml", task("lint"), task("test"))}},
			cfg:  miseTasksCfg([]string{"lint", "test"}),
			want: []string{},
		},
		{
			name: "one group: the finding lists what is missing",
			mise: &ir.MiseScan{Projects: []ir.MiseProject{project("mise.toml", task("lint"))}},
			cfg:  miseTasksCfg([]string{"lint", "test", "scan"}),
			want: []string{"ISSUE-1031 mise.toml: `mise.toml` does not declare the required tasks: missing `test` and `scan`"},
		},
		{
			name: "several groups: one satisfied group is enough",
			mise: &ir.MiseScan{Projects: []ir.MiseProject{project("mise.toml", task("lint"), task("security-scan"))}},
			cfg:  miseTasksCfg([]string{"lint", "scan"}, []string{"lint", "security-scan"}),
			want: []string{},
		},
		{
			name: "several groups: a failure lists each group",
			mise: &ir.MiseScan{Projects: []ir.MiseProject{project("mise.toml", task("lint"))}},
			cfg:  miseTasksCfg([]string{"lint", "scan"}, []string{"lint", "security-scan"}),
			want: []string{"ISSUE-1031 mise.toml: `mise.toml` declares no group of the required tasks: group 1 misses `scan`, group 2 misses `security-scan`"},
		},
		{
			name: "an alias and a glob satisfy a requirement",
			mise: &ir.MiseScan{Projects: []ir.MiseProject{project("mise.toml", task("golangci", "lint"), task("test:unit"))}},
			cfg:  miseTasksCfg([]string{"lint", "test:*"}),
			want: []string{},
		},
		{
			name: "each project is judged on its own",
			mise: &ir.MiseScan{Projects: []ir.MiseProject{
				project("mise.toml", task("lint"), task("test")),
				project("svc/mise.toml", task("lint")),
			}},
			cfg:  miseTasksCfg([]string{"lint", "test"}),
			want: []string{"ISSUE-1031 svc/mise.toml: `svc/mise.toml` does not declare the required tasks: missing `test`"},
		},
		{
			name: "includes that were not read are named, and never satisfy a requirement",
			mise: &ir.MiseScan{Projects: []ir.MiseProject{{
				Path: "mise.toml", Tasks: []ir.MiseTask{task("lint")},
				UnreadIncludes: []string{"git::https://github.com/org/shared.git//tasks?ref=v1"},
			}}},
			cfg:  miseTasksCfg([]string{"lint", "test"}),
			want: []string{"ISSUE-1031 mise.toml: `mise.toml` does not declare the required tasks: missing `test` (tasks from `git::https://github.com/org/shared.git//tasks?ref=v1` were not read)"},
		},
		{
			name: "exemptPaths skips a project",
			mise: &ir.MiseScan{Projects: []ir.MiseProject{project("examples/a/mise.toml")}},
			cfg:  withExemptPaths(miseTasksCfg([]string{"lint"}), "examples/**"),
			want: []string{},
		},
		{
			name: "a glob matches an alias",
			mise: &ir.MiseScan{Projects: []ir.MiseProject{project("mise.toml", task("golangci", "lint-go"))}},
			cfg:  miseTasksCfg([]string{"lint*"}),
			want: []string{},
		},
		{
			name: "a project with no task at all",
			mise: &ir.MiseScan{Projects: []ir.MiseProject{project("mise.toml")}},
			cfg:  miseTasksCfg([]string{"lint"}),
			want: []string{"ISSUE-1031 mise.toml: `mise.toml` does not declare the required tasks: missing `lint`"},
		},
		{
			name: "two unread includes are both named",
			mise: &ir.MiseScan{Projects: []ir.MiseProject{{
				Path: "mise.toml", UnreadIncludes: []string{"git::a", "oci::b"},
			}}},
			cfg:  miseTasksCfg([]string{"lint"}),
			want: []string{"ISSUE-1031 mise.toml: `mise.toml` does not declare the required tasks: missing `lint` (tasks from `git::a` and `oci::b` were not read)"},
		},
		{
			name: "the tasks check abstains when its block is absent",
			mise: &ir.MiseScan{Projects: []ir.MiseProject{project("mise.toml")}},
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
			if got := miseTaskFindings(findings); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("findings =\n%v\nwant\n%v", got, tc.want)
			}
		})
	}
}
