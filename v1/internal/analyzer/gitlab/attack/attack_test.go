package attack

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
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
			got, err := Finder(&document.Document{CI: &model.Config{}})(t.Context(), tt.findings)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestPoliciesReadInputFields(t *testing.T) {
	t.Parallel()
	tests := []struct {
		rule  string
		input any
	}{
		{rule: "gitlab.attack.injected_text.paths", input: injectedTextInput{}},
		{rule: "gitlab.attack.untrusted_code.paths", input: untrustedCodeInput{}},
		{rule: "gitlab.attack.cached_code.paths", input: cachedCodeInput{}},
		{rule: "gitlab.attack.dependency.paths", input: dependencyInput{}},
		{rule: "gitlab.attack.installed_tool.paths", input: installedToolInput{}},
	}
	for _, tt := range tests {
		t.Run(tt.rule, func(t *testing.T) {
			t.Parallel()
			policytest.AssertFields(t, tt.rule, tt.input)
		})
	}
}
