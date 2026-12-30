package plan

import (
	"context"
	"fmt"
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/finding"
)

func disabledPathChecks(s step, offline bool, only, skip []string) []string {
	var keys []string
	name := s.analyzer.Name()
	starts := s.analyzer.PathChecks(offline)
	for _, c := range s.controls {
		if !selected(only, skip, name, c.Name) {
			continue
		}
		for _, off := range c.Off {
			if !slices.Contains(starts, off.Check) || offline && slices.ContainsFunc(off.Needs, onlineOnly) {
				continue
			}
			key := name
			if off.Key != "" {
				key = qualified(name, off.Key)
			}
			if !slices.Contains(keys, key) {
				keys = append(keys, key)
			}
		}
	}
	return keys
}

func (p *Plan) uncheckedIn(ctx context.Context, finders map[string]analyzer.PathFinder) ([]string, error) {
	if len(p.uncheckedTools) == 0 {
		return p.unchecked, nil
	}
	anyTool := []finding.Finding{{Installs: []finding.Install{finding.AnyTool()}}}
	for name, find := range finders {
		if find == nil {
			continue
		}
		paths, err := find(ctx, anyTool)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if len(paths) > 0 {
			return slices.Concat(p.unchecked, p.uncheckedTools), nil
		}
	}
	return p.unchecked, nil
}
