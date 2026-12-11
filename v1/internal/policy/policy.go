package policy

import (
	"cmp"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"sync"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/pkg/config"
)

const query = "data.plumber.deny"

//go:embed policies/plumber policies/github policies/gitlab policies/lib
var policies embed.FS

var compiler = sync.OnceValues(func() (*ast.Compiler, error) {
	return compile(policies)
})

func compile(fsys fs.FS) (*ast.Compiler, error) {
	modules := map[string]string{}
	err := fs.WalkDir(fsys, ".", func(name string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && d.Name() == "testdata":
			return fs.SkipDir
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

type Document interface {
	Provider() string
}

type Input struct {
	Document Document
	Controls []Control
}

type regoInput struct {
	Provider string    `json:"provider"`
	Document Document  `json:"document"`
	Controls []Control `json:"controls"`
}

func Eval(ctx context.Context, in Input) ([]finding.Finding, error) {
	if in.Document == nil {
		return nil, errors.New("no document to evaluate")
	}
	if len(in.Controls) == 0 {
		return nil, errors.New("no control to run")
	}
	c, err := compiler()
	if err != nil {
		return nil, err
	}
	input := regoInput{Provider: in.Document.Provider(), Document: in.Document, Controls: in.Controls}
	rs, err := rego.New(rego.Compiler(c), rego.Query(query), rego.Input(input)).Eval(ctx)
	if err != nil {
		return nil, fmt.Errorf("evaluate %s: %w", query, err)
	}
	return findings(rs)
}

func findings(rs rego.ResultSet) ([]finding.Finding, error) {
	if len(rs) != 1 || len(rs[0].Expressions) != 1 {
		return nil, fmt.Errorf("%s returned no deny set", query)
	}
	data, err := json.Marshal(rs[0].Expressions[0].Value)
	if err != nil {
		return nil, fmt.Errorf("encode the findings: %w", err)
	}
	var out []finding.Finding
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("decode the findings: %w", err)
	}
	for i, f := range out {
		issue, ok := config.LookupIssue(f.Code)
		if !ok {
			return nil, fmt.Errorf("the catalog has no %s", f.Code)
		}
		out[i].Severity = cmp.Or(f.Severity, issue.Severity)
	}
	finding.Sort(out)
	return out, nil
}
