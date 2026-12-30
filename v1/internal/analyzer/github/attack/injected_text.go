package attack

import (
	"context"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
)

type injectedTextInput struct {
	Jobs []job `json:"jobs"`
}

func injectedText(ctx context.Context, doc *document.Document, findings []finding.Finding) ([]finding.Path, error) {
	jobs := jobsWith(doc, findings, runControl)
	if len(jobs) == 0 {
		return nil, nil
	}
	return policy.Paths(ctx, "github.attack.injected_text", injectedTextInput{Jobs: jobs})
}
