package model

import "strings"

type ToolVersions struct {
	Path  string
	Tools []Tool
}

func ParseToolVersions(path string, data []byte) (*ToolVersions, error) {
	v := &ToolVersions{Path: path}
	line := 0
	for text := range strings.Lines(string(data)) {
		line++
		text, _, _ = strings.Cut(text, "#")
		if fields := strings.Fields(text); len(fields) > 0 {
			name, _ := SplitOptions(strings.TrimRight(fields[0], ":"), line)
			v.Tools = append(v.Tools, Tool{Name: name, Version: strings.Join(fields[1:], " "), Line: line})
		}
	}
	return v, nil
}

func ToolName(name string) string {
	name = strings.TrimPrefix(name, "core:")
	switch name {
	case "nodejs":
		return "node"
	case "golang":
		return "go"
	case "dotnet-core":
		return "dotnet"
	}
	return name
}
