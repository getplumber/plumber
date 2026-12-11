package policy

import (
	"encoding/json"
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

	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/pkg/config"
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

type doc struct {
	provider string
	fields   any
}

func (d doc) Provider() string { return d.provider }

func (d doc) MarshalJSON() ([]byte, error) { return json.Marshal(d.fields) }

type fields map[string]any

func (fields) IsEnabled() bool { return true }

func TestEval(t *testing.T) {
	t.Parallel()
	const control = "container"
	controls := []Control{{Name: control, Checks: []Check{
		{Name: "forbidden_tags", Config: fields{"tags": []string{"latest"}, "must_be_pinned_by_digest": true}},
	}}}
	type want struct {
		findings []finding.Finding
		error    assert.ErrorAssertionFunc
	}
	tests := []struct {
		name  string
		input Input
		want  want
	}{
		{
			name: "github forbidden tag",
			input: Input{
				Document: doc{provider: "github", fields: map[string]any{
					"workflows": []any{map[string]any{
						"path": ".github/workflows/ci.yml",
						"jobs": []any{map[string]any{"id": "build", "line": 7, "container": map[string]any{"ref": "node:latest", "line": 9}}},
					}},
				}},
				Controls: controls,
			},
			want: want{
				findings: []finding.Finding{
					{
						Code: "ISSUE-102", Control: control, Severity: "medium",
						File: ".github/workflows/ci.yml", Line: 9, Job: "build", Image: "node:latest", Tag: "latest",
						Message: "Job `build` uses the forbidden tag `latest` of image `node:latest`.",
					},
					{
						Code: "ISSUE-103", Control: control, Severity: "high",
						File: ".github/workflows/ci.yml", Line: 9, Job: "build", Image: "node:latest", Tag: "latest",
						Message: "Job `build` uses image `node:latest` without a digest.",
					},
				},
				error: assert.NoError,
			},
		},
		{
			name: "gitlab",
			input: Input{
				Document: doc{provider: "gitlab", fields: map[string]any{
					"ci": map[string]any{
						"path": ".gitlab-ci.yml",
						"jobs": []any{map[string]any{
							"name": "build", "line": 2, "inherit_default_image": true,
							"image": map[string]any{"ref": "node:22", "line": 3},
						}},
					},
				}},
				Controls: controls,
			},
			want: want{
				findings: []finding.Finding{{
					Code: "ISSUE-103", Control: control, Severity: "high",
					File: ".gitlab-ci.yml", Line: 3, Job: "build", Image: "node:22", Tag: "22",
					Message: "Job `build` uses image `node:22` without a digest.",
				}},
				error: assert.NoError,
			},
		},
		{
			name: "empty document",
			input: Input{
				Document: doc{provider: "github", fields: map[string]any{"workflows": []any{}}},
				Controls: controls,
			},
			want: want{findings: []finding.Finding{}, error: assert.NoError},
		},
		{
			name: "github document, gitlab provider",
			input: Input{
				Document: doc{provider: "gitlab", fields: map[string]any{"workflows": []any{map[string]any{
					"path": ".github/workflows/ci.yml",
					"jobs": []any{map[string]any{"id": "build", "line": 7, "container": map[string]any{"ref": "node:latest", "line": 9}}},
				}}}},
				Controls: controls,
			},
			want: want{findings: []finding.Finding{}, error: assert.NoError},
		},
		{
			name:  "no document",
			input: Input{Controls: controls},
			want:  want{error: errorContains("no document to evaluate")},
		},
		{
			name:  "nil controls",
			input: Input{Document: doc{provider: "github", fields: map[string]any{}}},
			want:  want{error: errorContains("no control to run")},
		},
		{
			name:  "empty controls",
			input: Input{Document: doc{provider: "github", fields: map[string]any{}}, Controls: []Control{}},
			want:  want{error: errorContains("no control to run")},
		},
		{
			name:  "document not encodable",
			input: Input{Document: doc{provider: "github", fields: func() {}}, Controls: controls},
			want:  want{error: errorContains("evaluate data.plumber.deny")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := Eval(t.Context(), tt.input)
			tt.want.error(t, err)
			if err != nil {
				return
			}
			assert.Equal(t, tt.want.findings, got)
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
			name: "policies without tests or testdata",
			fsys: fstest.MapFS{
				"policies/a/b.rego":          {Data: []byte("package a.b\n\ndeny := set()\n")},
				"policies/a/b_test.rego":     {Data: []byte("not rego")},
				"policies/a/testdata/x.rego": {Data: []byte("not rego")},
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
			name: "severity of the code",
			rs:   result([]any{map[string]any{"code": "ISSUE-102", "line": 3, "control": "a"}}),
			want: want{findings: []finding.Finding{{Code: "ISSUE-102", Line: 3, Control: "a", Severity: "medium"}}, error: assert.NoError},
		},
		{
			name: "severity set by the policy",
			rs:   result([]any{map[string]any{"code": "ISSUE-102", "severity": "low"}}),
			want: want{findings: []finding.Finding{{Code: "ISSUE-102", Severity: "low"}}, error: assert.NoError},
		},
		{
			name: "unknown code",
			rs:   result([]any{map[string]any{"code": "ISSUE-999"}}),
			want: want{error: errorContains("the catalog has no ISSUE-999")},
		},
		{name: "empty deny set", rs: result([]any{}), want: want{findings: []finding.Finding{}, error: assert.NoError}},
		{name: "empty result", rs: rego.ResultSet{}, want: want{error: errorContains("returned no deny set")}},
		{name: "two results", rs: append(result([]any{}), result([]any{})...), want: want{error: errorContains("returned no deny set")}},
		{name: "not a set", rs: result("x"), want: want{error: errorContains("decode the findings")}},
		{name: "value JSON can't encode", rs: result(func() {}), want: want{error: errorContains("encode the findings")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := findings(tt.rs)
			tt.want.error(t, err)
			if err != nil {
				return
			}
			assert.Equal(t, tt.want.findings, got)
		})
	}
}

func raisedCodes(c *ast.Compiler, module *ast.Module) []string {
	issueCode := regexp.MustCompile(`^ISSUE-\d+$`)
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
	c, err := compiler()
	require.NoError(t, err)
	codes := map[string][]string{}
	for _, topic := range config.NewCatalog("").Controls {
		for _, issue := range topic.Issues {
			for _, provider := range issue.Providers {
				name := path.Join("policies", provider, topic.Name, issue.Setting, "policy.rego")
				codes[name] = append(codes[name], issue.Code)
			}
		}
	}
	var policies int
	for name, module := range c.Modules {
		if path.Base(name) != "policy.rego" {
			continue
		}
		policies++
		assert.Contains(t, codes, name, "a policy whose setting has no issue in the catalog")
		assert.ElementsMatch(t, codes[name], raisedCodes(c, module), "the codes of the catalog and of %s", name)
	}
	assert.Positive(t, policies)
}
