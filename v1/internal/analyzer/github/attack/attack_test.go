package attack

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy/policytest"
)

func TestFinder(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		findings []finding.Finding
		want     []finding.Path
	}{
		{name: "no finding"},
		{name: "a finding that starts no path", findings: []finding.Finding{{Code: "X", Control: "x"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := Finder(&document.Document{})(t.Context(), tt.findings)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestPoliciesReadInputFields(t *testing.T) {
	t.Parallel()
	tests := []struct {
		rule   string
		input  any
		others []string
	}{
		{rule: "github.attack.injected_text.paths", input: injectedTextInput{}},
		{rule: "github.attack.untrusted_code.paths", input: untrustedCodeInput{}, others: []string{"run_id"}},
		{rule: "github.attack.dependency.paths", input: dependencyInput{}},
		{rule: "github.attack.installed_tool.paths", input: installedToolInput{}, others: []string{"install_args"}},
	}
	for _, tt := range tests {
		t.Run(tt.rule, func(t *testing.T) {
			t.Parallel()
			policytest.AssertFields(t, tt.rule, tt.input, tt.others...)
		})
	}
}
