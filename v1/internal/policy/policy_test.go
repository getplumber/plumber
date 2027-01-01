package policy

import (
	"io/fs"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/catalog/builtin"
	"github.com/getplumber/plumber/v1/internal/finding"
)

func errorContains(s string) assert.ErrorAssertionFunc {
	return func(t assert.TestingT, err error, msgAndArgs ...any) bool {
		return assert.ErrorContains(t, err, s, msgAndArgs...)
	}
}

func errorHasPrefix(prefix string) assert.ErrorAssertionFunc {
	return func(t assert.TestingT, err error, msgAndArgs ...any) bool {
		if err == nil {
			return assert.Fail(t, "an error was expected", msgAndArgs...)
		}
		return assert.True(t, strings.HasPrefix(err.Error(), prefix), append([]any{"error %q has no prefix %q", err, prefix}, msgAndArgs...)...)
	}
}

func TestEval(t *testing.T) {
	t.Parallel()
	node := map[string]any{
		"ref": "node:latest", "job": "build", "file": ".github/workflows/ci.yml", "line": 9,
		"tag": "latest", "digest": "", "repository": "docker.io/library/node", "resolved": true,
	}
	settings := func(images ...any) map[string]any {
		return map[string]any{"images": images, "config": map[string]any{"tags": []string{"latest"}, "must_be_pinned_by_digest": true, "exempt_images": []string{}}}
	}
	type want struct {
		findings []finding.Finding
		error    assert.ErrorAssertionFunc
	}
	tests := []struct {
		name  string
		pkg   string
		input any
		want  want
	}{
		{
			name:  "findings",
			pkg:   "github.workflow.container.forbidden_tags",
			input: settings(node),
			want: want{
				findings: []finding.Finding{
					{
						Code: "GH-WORKFLOW-CONTAINER-1",
						File: ".github/workflows/ci.yml", Line: 9, Job: "build", Image: "node:latest", Tag: "latest",
						Message: "Job `build` uses the forbidden tag `latest` of image `node:latest`.", Refs: []string{"node:latest"},
					},
					{
						Code: "GH-WORKFLOW-CONTAINER-2",
						File: ".github/workflows/ci.yml", Line: 9, Job: "build", Image: "node:latest", Tag: "latest",
						Message: "Job `build` uses image `node:latest` without a digest.", Refs: []string{"node:latest"},
					},
				},
				error: assert.NoError,
			},
		},
		{
			name:  "no finding",
			pkg:   "github.workflow.container.forbidden_tags",
			input: settings(),
			want:  want{findings: []finding.Finding{}, error: assert.NoError},
		},
		{
			name:  "no such policy",
			pkg:   "github.workflow.container.missing",
			input: settings(),
			want:  want{error: errorContains("data.github.workflow.container.missing.deny returned no set")},
		},
		{
			name:  "input not encodable",
			pkg:   "github.workflow.container.forbidden_tags",
			input: func() {},
			want:  want{error: errorContains("evaluate data.github.workflow.container.forbidden_tags.deny")},
		},
		{
			name: "a pattern that isn't a glob",
			pkg:  "github.workflow.container.forbidden_tags",
			input: map[string]any{
				"images": []any{node},
				"config": map[string]any{"tags": []string{"[main"}, "must_be_pinned_by_digest": false, "exempt_images": []string{}},
			},
			want: want{error: errorContains("glob.match")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := Eval(t.Context(), tt.pkg, tt.input)
			tt.want.error(t, err)
			if err != nil {
				return
			}
			assert.Equal(t, tt.want.findings, got)
		})
	}
}

func TestPaths(t *testing.T) {
	t.Parallel()
	job := map[string]any{
		"texts": []any{},
		"link":  map[string]any{"code": "GH-WORKFLOW-RUN-1", "file": "ci.yml", "line": 7, "refs": []string{"github.event.issue.title"}},
		"file":  "ci.yml", "line": 4, "conditions": []any{}, "state": "", "environments": []any{}, "started": "ci.yml", "permissions": []any{},
		"events":  []any{map[string]any{"key": "issues", "name": "issues", "file": "ci.yml", "line": 1, "types": []any{}, "upstream": map[string]any{"event": "", "state": "", "types": []any{}}}},
		"secrets": []any{map[string]any{"name": "KEY", "file": "ci.yml", "line": 9}},
	}
	type want struct {
		titles []string
		error  assert.ErrorAssertionFunc
	}
	tests := []struct {
		name  string
		pkg   string
		input any
		want  want
	}{
		{name: "a path", pkg: "github.attack.injected_text", input: map[string]any{"jobs": []any{job}, "restorers": []any{}}, want: want{titles: []string{"Anyone who opens an issue can use KEY"}, error: assert.NoError}},
		{name: "no path", pkg: "github.attack.injected_text", input: map[string]any{"jobs": []any{}}, want: want{error: assert.NoError}},
		{name: "no such policy", pkg: "github.attack.missing", want: want{error: errorContains("data.github.attack.missing.paths returned no set")}},
		{name: "input not encodable", pkg: "github.attack.injected_text", input: func() {}, want: want{error: errorContains("evaluate data.github.attack.injected_text.paths")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			paths, err := Paths(t.Context(), tt.pkg, tt.input)
			tt.want.error(t, err)
			var titles []string
			for _, p := range paths {
				titles = append(titles, p.Title)
			}
			assert.Equal(t, tt.want.titles, titles)
		})
	}
}

func TestCompile(t *testing.T) {
	t.Parallel()
	type want struct {
		modules []string
		error   assert.ErrorAssertionFunc
	}
	tests := []struct {
		name string
		fsys fs.FS
		want want
	}{
		{
			name: "policies without their tests",
			fsys: fstest.MapFS{
				"policies/a/b.rego":      {Data: []byte("package a.b\n\ndeny := set()\n")},
				"policies/a/b_test.rego": {Data: []byte("not rego")},
			},
			want: want{modules: []string{"policies/a/b.rego"}, error: assert.NoError},
		},
		{name: "no policy", fsys: fstest.MapFS{}, want: want{error: assert.NoError}},
		{
			name: "invalid Rego",
			fsys: fstest.MapFS{"p/a.rego": {Data: []byte("package")}},
			want: want{error: errorHasPrefix("compile the policies: ")},
		},
		{
			name: "unreadable policy",
			fsys: fstest.MapFS{"p/a.rego": {Mode: fs.ModeSymlink, Data: []byte("nowhere")}},
			want: want{error: errorHasPrefix("read the policies: ")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, err := compile(tt.fsys)
			tt.want.error(t, err)
			if err != nil {
				return
			}
			var got []string
			for name := range c.Modules {
				got = append(got, name)
			}
			slices.Sort(got)
			assert.Equal(t, tt.want.modules, got)
		})
	}
}

func TestFindings(t *testing.T) {
	t.Parallel()
	result := func(value any) rego.ResultSet {
		return rego.ResultSet{{Expressions: []*rego.ExpressionValue{{Value: value}}}}
	}
	type want struct {
		findings []finding.Finding
		error    assert.ErrorAssertionFunc
	}
	tests := []struct {
		name string
		rs   rego.ResultSet
		want want
	}{
		{
			name: "the facts of a finding",
			rs:   result([]any{map[string]any{"code": "GH-WORKFLOW-CONTAINER-1", "line": 3, "control": "a", "refs": []any{"r"}, "advisories": []any{"GHSA-1"}, "missing": "rustup", "installs": []any{map[string]any{"tool": "node", "platforms": []any{"linux"}}}}}),
			want: want{findings: []finding.Finding{{Code: "GH-WORKFLOW-CONTAINER-1", Line: 3, Control: "a", Refs: []string{"r"}, Advisories: []string{"GHSA-1"}, Missing: "rustup", Installs: []finding.Install{{Tool: "node", Platforms: []string{"linux"}}}}}, error: assert.NoError},
		},
		{
			name: "a convention",
			rs:   result([]any{map[string]any{"code": "MISE-TASKS-1"}}),
			want: want{findings: []finding.Finding{{Code: "MISE-TASKS-1", Convention: true}}, error: assert.NoError},
		},
		{
			name: "unknown code",
			rs:   result([]any{map[string]any{"code": "GL-CI-IMAGE-999"}}),
			want: want{error: errorContains("the catalog has no GL-CI-IMAGE-999")},
		},
		{name: "empty deny set", rs: result([]any{}), want: want{findings: []finding.Finding{}, error: assert.NoError}},
		{name: "empty result", rs: rego.ResultSet{}, want: want{error: errorContains("returned no set")}},
		{name: "two results", rs: append(result([]any{}), result([]any{})...), want: want{error: errorContains("returned no set")}},
		{name: "not a set", rs: result("x"), want: want{error: errorContains("decode data.p.deny")}},
		{name: "value JSON can't encode", rs: result(func() {}), want: want{error: errorContains("encode data.p.deny")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := findings("data.p.deny", tt.rs)
			tt.want.error(t, err)
			if err != nil {
				return
			}
			assert.Equal(t, tt.want.findings, got)
		})
	}
}

func raisedCodes(c *ast.Compiler, module *ast.Module) []string {
	issueCode := regexp.MustCompile(`^(GH|GL|MISE)(-[A-Z]+)+-\d+$`)
	codes := map[string]bool{}
	seen := map[*ast.Rule]bool{}
	var visit func(rule *ast.Rule)
	visit = func(rule *ast.Rule) {
		if seen[rule] {
			return
		}
		seen[rule] = true
		ast.WalkTerms(rule, func(term *ast.Term) bool {
			if s, ok := term.Value.(ast.String); ok && issueCode.MatchString(string(s)) {
				codes[string(s)] = true
			}
			return false
		})
		for dependency := range c.Graph.Dependencies(rule) {
			if next, ok := dependency.(*ast.Rule); ok {
				visit(next)
			}
		}
	}
	for _, rule := range module.Rules {
		visit(rule)
	}
	return slices.Collect(maps.Keys(codes))
}

func TestPolicyCodesMatchCatalog(t *testing.T) {
	t.Parallel()
	c, err := Compiler()
	require.NoError(t, err)
	var policies int
	for name, module := range c.Modules {
		if path.Base(name) != "policy.rego" {
			continue
		}
		policies++
		parts := strings.Split(path.Dir(name), "/")
		require.GreaterOrEqual(t, len(parts), 4, "%s isn't policies/<analyzer>/<control>/<check>/policy.rego", name)
		last := len(parts) - 1
		assert.ElementsMatch(t, catalogCodes(strings.Join(parts[1:last], "."), parts[last]), raisedCodes(c, module), "the codes of the catalog and of %s", name)
	}
	assert.Positive(t, policies)
}

func catalogCodes(control, check string) []string {
	var codes []string
	for _, c := range builtin.New("").Controls {
		if c.Path() != control {
			continue
		}
		for _, issue := range c.Issues {
			if issue.Setting == check && !slices.Contains(codes, issue.Code) {
				codes = append(codes, issue.Code)
			}
		}
	}
	return codes
}
