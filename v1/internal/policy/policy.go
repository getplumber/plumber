// Package policy compiles the embedded Rego policies and evaluates them.
package policy

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"sync"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"github.com/getplumber/plumber/v1/internal/catalog/builtin"
	"github.com/getplumber/plumber/v1/internal/finding"
)

//go:embed policies
var policies embed.FS

var Compiler = sync.OnceValues(func() (*ast.Compiler, error) {
	return compile(policies)
})

func compile(fsys fs.FS) (*ast.Compiler, error) {
	modules := map[string]string{}
	err := fs.WalkDir(fsys, ".", func(name string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() || path.Ext(name) != ".rego" || strings.HasSuffix(name, "_test.rego"):
			return nil
		}
		src, err := fs.ReadFile(fsys, name)
		if err != nil {
			return err
		}
		modules[name] = string(src)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("read the policies: %w", err)
	}
	c, err := ast.CompileModules(modules)
	if err != nil {
		return nil, fmt.Errorf("compile the policies: %w", err)
	}
	return c, nil
}

var (
	queriesMu sync.Mutex
	queries   = map[string]func() (rego.PreparedEvalQuery, error){}
)

func prepare(ctx context.Context, query string) (rego.PreparedEvalQuery, error) {
	queriesMu.Lock()
	prepared, ok := queries[query]
	if !ok {
		prepared = sync.OnceValues(func() (rego.PreparedEvalQuery, error) {
			c, err := Compiler()
			if err != nil {
				return rego.PreparedEvalQuery{}, err
			}
			return rego.New(rego.Compiler(c), rego.Query(query), rego.StrictBuiltinErrors(true)).PrepareForEval(context.WithoutCancel(ctx))
		})
		queries[query] = prepared
	}
	queriesMu.Unlock()
	return prepared()
}

func Eval(ctx context.Context, pkg string, input any) ([]finding.Finding, error) {
	query := "data." + pkg + ".deny"
	rs, err := eval(ctx, query, input)
	if err != nil {
		return nil, err
	}
	return findings(query, rs)
}

func Paths(ctx context.Context, pkg string, input any) ([]finding.Path, error) {
	query := "data." + pkg + ".paths"
	rs, err := eval(ctx, query, input)
	if err != nil {
		return nil, err
	}
	found, err := decode[attack](query, rs)
	if err != nil {
		return nil, err
	}
	out := make([]finding.Path, len(found))
	for i, f := range found {
		out[i] = f.Path
		out[i].Also, out[i].Whole = f.Also, f.Whole
	}
	return out, nil
}

func eval(ctx context.Context, query string, input any) (rego.ResultSet, error) {
	prepared, err := prepare(ctx, query)
	if err != nil {
		return nil, err
	}
	rs, err := prepared.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		return nil, fmt.Errorf("evaluate %s: %w", query, err)
	}
	return rs, nil
}

type attack struct {
	finding.Path

	Also  []finding.Source `json:"also"`
	Whole bool             `json:"whole"`
}

type denied struct {
	finding.Finding

	Refs       []string       `json:"refs"`
	Texts      []finding.Text `json:"texts"`
	Advisories []string       `json:"advisories"`
	Missing    string         `json:"missing"`

	Installs []finding.Install `json:"installs"`
}

func findings(query string, rs rego.ResultSet) ([]finding.Finding, error) {
	all, err := decode[denied](query, rs)
	if err != nil {
		return nil, err
	}
	out := make([]finding.Finding, len(all))
	for i, f := range all {
		issue, ok := builtin.LookupIssue(f.Code)
		if !ok {
			return nil, fmt.Errorf("the catalog has no %s", f.Code)
		}
		out[i] = f.Finding
		out[i].Refs, out[i].Convention = f.Refs, issue.Convention
		out[i] = out[i].WithTexts(f.Texts)
		out[i].Advisories, out[i].Missing, out[i].Installs = f.Advisories, f.Missing, f.Installs
	}
	return out, nil
}

func decode[T any](query string, rs rego.ResultSet) ([]T, error) {
	if len(rs) != 1 || len(rs[0].Expressions) != 1 {
		return nil, fmt.Errorf("%s returned no set", query)
	}
	data, err := json.Marshal(rs[0].Expressions[0].Value)
	if err != nil {
		return nil, fmt.Errorf("encode %s: %w", query, err)
	}
	var out []T
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("decode %s: %w", query, err)
	}
	return out, nil
}
