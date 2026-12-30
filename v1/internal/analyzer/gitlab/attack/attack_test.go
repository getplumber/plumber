package attack

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/finding"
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
