// Package policytest checks that the policies and their Go inputs use the same field names.
package policytest

import (
	"maps"
	"reflect"
	"slices"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/jsonkey"
	"github.com/getplumber/plumber/v1/internal/policy"
)

func AssertFields(t *testing.T, rule string, input any, others ...string) {
	t.Helper()
	c, err := policy.Compiler()
	require.NoError(t, err)
	assert.Empty(t, unknownFields(c, rule, reflect.TypeOf(input), others), "data.%s reads fields that %T doesn't have", rule, input)
}

func unknownFields(c *ast.Compiler, rule string, input reflect.Type, others []string) []string {
	f := fields{known: map[string]bool{}, maps: map[string]bool{}, read: map[string]bool{}}
	f.addType(input, map[reflect.Type]bool{})
	for _, name := range others {
		f.known[name] = true
	}
	for _, r := range reachable(c, rule) {
		f.addRule(r)
	}
	maps.DeleteFunc(f.read, func(name string, _ bool) bool { return f.known[name] })
	return slices.Sorted(maps.Keys(f.read))
}

func reachable(c *ast.Compiler, rule string) []*ast.Rule {
	var rules []*ast.Rule
	traversal := ast.NewGraphTraversal(c.Graph)
	for _, start := range c.GetRules(ast.MustParseRef("data." + rule)) {
		util.DFS(traversal, func(node util.T) bool {
			if r, ok := node.(*ast.Rule); ok {
				rules = append(rules, r)
			}
			return false
		}, start)
	}
	return rules
}

type fields struct {
	known, maps, read map[string]bool
}

func (f fields) addType(t reflect.Type, seen map[reflect.Type]bool) {
	switch t.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map:
		f.addType(t.Elem(), seen)
	case reflect.Struct:
		if seen[t] {
			return
		}
		seen[t] = true
		for name, field := range jsonkey.Fields(t) {
			f.known[name] = true
			if field.Type.Kind() == reflect.Map {
				f.maps[name] = true
			}
			f.addType(field.Type, seen)
		}
	default:
	}
}

func (f fields) addRule(r *ast.Rule) {
	variables := map[ast.Var]ast.Ref{}
	ast.WalkExprs(r, func(e *ast.Expr) bool {
		switch {
		case e.IsEquality():
			addVariable(variables, e.Operand(0), e.Operand(1))
		case e.IsCall() && e.Operator().Equal(ast.ObjectGet.Ref()):
			f.addRead(getPath(variables, e.Operand(0), e.Operand(1)))
		}
		return false
	})
	ast.WalkTerms(r, func(term *ast.Term) bool {
		switch v := term.Value.(type) {
		case ast.Ref:
			f.addRead(v)
		case ast.Object:
			if !isFinding(v) {
				f.addKeys(v)
			}
		}
		return false
	})
}

func (f fields) addRead(path ast.Ref) {
	if ast.BuiltinMap[path.String()] != nil || path.HasPrefix(ast.DefaultRootRef) {
		return
	}
	inMap := false
	for _, term := range path[1:] {
		name, ok := term.Value.(ast.String)
		if ok && !inMap {
			f.read[string(name)] = true
		}
		inMap = ok && !inMap && f.maps[string(name)]
	}
}

func (f fields) addKeys(o ast.Object) {
	o.Foreach(func(key, _ *ast.Term) {
		if name, ok := key.Value.(ast.String); ok {
			f.known[string(name)] = true
		}
	})
}

func addVariable(variables map[ast.Var]ast.Ref, left, right *ast.Term) {
	name, isVar := left.Value.(ast.Var)
	ref, isRef := right.Value.(ast.Ref)
	if isVar && isRef {
		variables[name] = ref
	}
}

func getPath(variables map[ast.Var]ast.Ref, object, key *ast.Term) ast.Ref {
	path := ast.Ref{object}
	if name, ok := object.Value.(ast.Var); ok && variables[name] != nil {
		path = variables[name]
	}
	keys, ok := key.Value.(*ast.Array)
	if !ok {
		return path.Append(key)
	}
	keys.Foreach(func(k *ast.Term) { path = path.Append(k) })
	return path
}

func isFinding(o ast.Object) bool {
	return o.Get(ast.StringTerm("code")) != nil && o.Get(ast.StringTerm("message")) != nil
}
