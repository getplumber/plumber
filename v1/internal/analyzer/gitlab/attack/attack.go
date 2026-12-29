package attack

import (
	"context"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/finding"
)

type kind func(ctx context.Context, doc *document.Document, findings []finding.Finding) ([]finding.Path, error)

func Paths(ctx context.Context, doc *document.Document, findings []finding.Finding) ([]finding.Path, error) {
	var out []finding.Path
	for _, find := range []kind{injectedText, untrustedCode, cachedCode, dependency} {
		paths, err := find(ctx, doc, findings)
		if err != nil {
			return nil, err
		}
		out = append(out, paths...)
	}
	return out, nil
}
