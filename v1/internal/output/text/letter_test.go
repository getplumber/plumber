package text

import (
	"testing"

	"github.com/charmbracelet/lipgloss"
	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/grade"
)

func TestLetterOf(t *testing.T) {
	t.Parallel()
	for _, g := range []grade.Grade{"A", "B", "C", "D", "E"} {
		rows := letterOf(g)
		assert.Len(t, rows, 6, g)
		for _, row := range rows {
			assert.Equal(t, 8, lipgloss.Width(row), g)
		}
	}
}
