// Package attack finds the attack paths of a GitHub repository, one file per kind of path.
package attack

import (
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/shared/attack"
)

func Checks() []string {
	return slices.Concat(textChecks, codeChecks, cacheChecks, dependencyChecks)
}

func Finder(doc *document.Document) analyzer.PathFinder {
	return attack.Finder(doc, injectedText, untrustedCode, dependency, installedTool)
}
