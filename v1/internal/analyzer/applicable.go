package analyzer

import "strings"

func applies(a Analyzer, in Input) bool {
	if in.Offline() {
		return Found(in.Files, a.Markers()...)
	}
	return a.Provider() == "" || a.Provider() == in.Provider.Name()
}

func describe(all []Analyzer) string {
	var parts []string
	for _, a := range all {
		markers := a.Markers()
		if len(markers) == 0 {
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
