// Package attack holds what the attack paths of both providers have in common.
package attack

import (
	"context"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/finding"
)

const MiseLocked = "MISE_LOCKED"

type Kind[D any] func(ctx context.Context, doc D, findings []finding.Finding) ([]finding.Path, error)

type Link struct {
	Code string   `json:"code"`
	File string   `json:"file"`
	Line int      `json:"line"`
	Refs []string `json:"refs"`
}

type ToolLink struct {
	Link     Link              `json:"link"`
	Installs []finding.Install `json:"installs"`
}

func Finder[D any](doc D, kinds ...Kind[D]) analyzer.PathFinder {
	return func(ctx context.Context, findings []finding.Finding) ([]finding.Path, error) {
		var out []finding.Path
		for _, find := range kinds {
			paths, err := find(ctx, doc, findings)
			if err != nil {
				return nil, err
			}
			out = append(out, paths...)
		}
		return out, nil
	}
}

func LinkOf(f finding.Finding) Link {
	return Link{Code: f.Code, File: f.File, Line: f.Line, Refs: f.Refs}
}

func ToolLinks(findings []finding.Finding) []ToolLink {
	var out []ToolLink
	for _, f := range findings {
		if len(f.Installs) > 0 {
			out = append(out, ToolLink{Link: LinkOf(f), Installs: f.Installs})
		}
	}
	return out
}
