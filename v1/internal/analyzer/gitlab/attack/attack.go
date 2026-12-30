// Package attack finds the attack paths of a GitLab project, one file per kind of path.
package attack

import (
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/shared/attack"
)

func Checks() []string {
	return slices.Concat(scriptChecks, variableChecks, projectCacheChecks, jobCacheChecks, jobDependencyChecks, includeChecks)
}

func Finder(doc *document.Document) analyzer.PathFinder {
	return attack.Finder(doc, injectedText, untrustedCode, cachedCode, dependency, installedTool)
}
