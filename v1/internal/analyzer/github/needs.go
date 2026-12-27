package github

import (
	"context"
	"sync"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
)

func needs(in analyzer.Input, doc *document.Document, controls []check.Control) map[string]analyzer.Read {
	var once sync.Once
	var err error
	imports := func(ctx context.Context) error {
		once.Do(func() { err = newImporter(in, doc, controls).run(ctx) })
		return err
	}
	return map[string]analyzer.Read{
		need.Imports.Name:      imports,
		need.Repositories.Name: imports,
		need.Revisions.Name:    imports,
		need.Advisories.Name:   imports,
		need.Sources.Name:      imports,
		need.Lockfile.Name: func(context.Context) (err error) {
			doc.Lockfile, err = readLockfile(in.Files)
			return err
		},
	}
}
