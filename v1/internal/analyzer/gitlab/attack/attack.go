// Package attack finds the attack paths of a GitLab project, one file per kind of path.
package attack

import (
	"context"
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/finding"
)

type kind func(ctx context.Context, doc *document.Document, findings []finding.Finding) ([]finding.Path, error)

func Checks() []string {
	return slices.Concat(scriptChecks, variableChecks, projectCacheChecks, jobCacheChecks, jobDependencyChecks, includeChecks)
}

func Finder(doc *document.Document) analyzer.PathFinder {
	return func(ctx context.Context, findings []finding.Finding) ([]finding.Path, error) {
		return Paths(ctx, doc, findings)
	}
}

func Paths(ctx context.Context, doc *document.Document, findings []finding.Finding) ([]finding.Path, error) {
	var out []finding.Path
	for _, find := range []kind{injectedText, untrustedCode, cachedCode, dependency, installedTool} {
		paths, err := find(ctx, doc, findings)
		if err != nil {
			return nil, err
		}
		out = append(out, paths...)
	}
	return out, nil
}
