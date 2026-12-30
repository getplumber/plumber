package text

import (
	"testing"

	"github.com/charmbracelet/lipgloss"
	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/config"
)

func TestLetterOf(t *testing.T) {
	t.Parallel()
	for _, grade := range []config.Grade{"A", "B", "C", "D", "E"} {
		rows := letterOf(grade)
		assert.Len(t, rows, 6, grade)
		for _, row := range rows {
			assert.Equal(t, 8, lipgloss.Width(row), grade)
		}
	}
}
