package model

import (
	"cmp"
	"strings"
)

type ToolVersions struct {
	Tools []Tool

	Plumber ToolVersionsFacts
}

func ParseToolVersions(path string, data []byte) (*ToolVersions, error) {
	v := &ToolVersions{Plumber: ToolVersionsFacts{Path: path}}
	line := 0
	for text := range strings.Lines(string(data)) {
		line++
		text, _, _ = strings.Cut(text, "#")
		if fields := strings.Fields(text); len(fields) > 0 {
			name, _ := SplitOptions(strings.TrimRight(fields[0], ":"), line)
			v.Tools = append(v.Tools, Tool{Name: name, Version: strings.Join(fields[1:], " "), Plumber: ToolFacts{Line: line}})
		}
	}
	return v, nil
}

func toolAliases() map[string]string {
	return map[string]string{"nodejs": "node", "golang": "go", "dotnet-core": "dotnet"}
}

func ToolName(name string) string {
	name = strings.TrimPrefix(name, "core:")
	return cmp.Or(toolAliases()[name], name)
}
