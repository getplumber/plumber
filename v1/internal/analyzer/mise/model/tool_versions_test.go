package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseToolVersions(t *testing.T) {
	t.Parallel()
	got, err := ParseToolVersions(".tool-versions", []byte("# tools\nnodejs 24 22 # lts\n\n  shellcheck:\t0.10.0\r\nubi:a/b[exe=b] 1"))
	require.NoError(t, err)
	assert.Equal(t, &ToolVersions{Plumber: ToolVersionsFacts{Path: ".tool-versions"}, Tools: []Tool{
		{Name: "nodejs", Version: "24 22", Plumber: ToolFacts{Line: 2}},
		{Name: "shellcheck", Version: "0.10.0", Plumber: ToolFacts{Line: 4}},
		{Name: "ubi:a/b", Version: "1", Plumber: ToolFacts{Line: 5}},
	}}, got)
}

func TestToolName(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{"nodejs": "node", "golang": "go", "core:dotnet-core": "dotnet", "jq": "jq"} {
		assert.Equal(t, want, ToolName(name))
	}
}
