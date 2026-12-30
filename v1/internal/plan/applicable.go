package plan

import (
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/check"
)

func onProvider(a analyzer.Analyzer, in analyzer.Input) bool {
	return in.Offline() || a.Provider() == "" || a.Provider() == in.Provider.Name()
}

func hasFilesToCheck(s step, in analyzer.Input) bool {
	markers := s.analyzer.Markers()
	switch {
	case !in.Offline():
		return true
	case len(markers) == 0:
		return slices.ContainsFunc(s.controls, func(c check.Control) bool { return !isOff(c) })
	}
	return analyzer.Found(in.Files, markers...)
}

func describe(all []analyzer.Analyzer) string {
	var parts []string
	for _, a := range all {
		markers := a.Markers()
		if len(markers) == 0 {
			parts = append(parts, a.Name()+" (no check turned on)")
			continue
		}
		part := a.Name() + " (" + strings.Trim(markers[0], "/")
		if len(markers) > 1 {
			part += ", ..."
		}
		parts = append(parts, part+")")
	}
	if len(parts) < 2 {
		return strings.Join(parts, "")
	}
	return strings.Join(parts[:len(parts)-1], ", ") + " or " + parts[len(parts)-1]
}
