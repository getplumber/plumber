// Package policy runs the Rego policies with OPA. The policies are embedded
// from policies/: plumber/ holds the entrypoint, github/ and gitlab/ one
// directory per control, and lib/ the functions both share
// (docs/project-structure.md, "Policies").
package policy

import (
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
)

// query is the entrypoint: plumber.rego runs every control of the list in the
// input.
const query = "data.plumber.deny"

// The policy sets and the functions they share. The Regal config stays out
// of the binary. go:embed can't leave out the
// _test.rego files and testdata/ that sit next to each policy, so compile
// skips them.
//
//go:embed policies/plumber policies/github policies/gitlab policies/lib
var policies embed.FS

// compiler compiles the embedded policies once.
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

// Document is a provider's typed document, which the policies read as input.
// Provider is the provider's name, github or gitlab: plumber.rego runs the
// policies of that provider.
type Document interface {
	Provider() string
}

// Input is what one evaluation reads: a document and the controls to run on
// it.
type Input struct {
	Document Document
	Controls []Control
}

// regoInput is the input of data.plumber.deny. plumber.rego gives each
// control's policy the document as input, with the control's config as
// input.config.
type regoInput struct {
	Provider string    `json:"provider"`
	Document Document  `json:"document"`
	Controls []Control `json:"controls"`
}

// Eval runs every control of in on its document in one evaluation and
// returns their findings, sorted by finding.Sort. Each finding's Control is
// the path of the control that raised it, such as
// container.image_must_not_use_forbidden_tags. An input without a document
// or without controls is an error: it could only find nothing.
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

// findings decodes the deny set of a result.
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
	finding.Sort(out)
	return out, nil
}
