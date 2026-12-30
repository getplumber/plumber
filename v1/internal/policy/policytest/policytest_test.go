package policytest

import (
	"reflect"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAssertFields(t *testing.T) {
	t.Parallel()
	type images struct {
		Image struct {
			Tag string `json:"tag"`
		} `json:"image"`
	}
	AssertFields(t, "lib.container.forbidden", images{}, "digest", "ref", "tags", "must_be_pinned_by_digest", "repository", "exempt_images", "resolved")
}

func TestUnknownFields(t *testing.T) {
	t.Parallel()
	type node struct {
		Name     string `json:"name"`
		Children []node `json:"children"`
	}
	type input struct {
		Nodes  []*node           `json:"nodes"`
		Labels map[string]string `json:"labels"`
	}
	library := "package lib\n\nlong(node) if count(node.name) > 3\n\nlong(node) if node.title\n\nunused(node) := node.other\n"
	tests := []struct {
		name   string
		policy string
		others []string
		want   []string
	}{
		{name: "fields of the input", policy: `deny contains child.name if some child in input.nodes[_].children`},
		{name: "a field that the input doesn't have", policy: `deny contains node.names if some node in input.nodes`, want: []string{"names"}},
		{name: "with object.get", policy: `deny contains object.get(node, "names", "") if some node in input.nodes`, want: []string{"names"}},
		{name: "in a function of a library", policy: `deny contains node.name if { some node in input.nodes; data.lib.long(node) }`, want: []string{"title"}},
		{name: "a field that the policy builds", policy: `deny contains built.size if some built in [{"size": count(input.nodes)}]`},
		{
			name:   "a finding doesn't add its fields",
			policy: `deny contains {"code": "X", "message": "", "line": node.line} if some node in input.nodes`,
			want:   []string{"line"},
		},
		{name: "a path with object.get", policy: `deny contains object.get(node, ["child", "name"], "") if some node in input.nodes`, want: []string{"child"}},
		{name: "a key of a map", policy: `deny contains input.labels.team`},
		{name: "a key of a map, with object.get", policy: `deny contains object.get(input.labels, "team", "")`},
		{name: "another name", policy: `deny contains input.optional`, others: []string{"optional"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, err := ast.CompileModules(map[string]string{"lib.rego": library, "p.rego": "package p\n\n" + tt.policy})
			require.NoError(t, err)
			assert.Equal(t, tt.want, unknownFields(c, "p.deny", reflect.TypeFor[input](), tt.others))
		})
	}
}
