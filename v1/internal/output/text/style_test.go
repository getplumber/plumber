package text

import (
	"testing"

	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/config"
)

func TestPalette(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		profile termenv.Profile
		want    string
	}{
		{name: "no color", profile: termenv.Ascii, want: "x"},
		{name: "256 colors", profile: termenv.ANSI256, want: "\x1b[38;5;44mx\x1b[0m"},
		{name: "every color", profile: termenv.TrueColor, want: "\x1b[38;2;9;195;195mx\x1b[0m"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, newPalette(tt.profile).paint(teal, "x"))
		})
	}
}

func TestGradeColor(t *testing.T) {
	t.Parallel()
	for grade, want := range map[config.Grade]lipgloss.Color{"A": green, "B": green, "C": yellow, "D": orange, "E": red} {
		assert.Equal(t, want, gradeColor(grade), grade)
	}
}

func TestSeverityColor(t *testing.T) {
	t.Parallel()
	for severity, want := range map[string]lipgloss.Color{"critical": red, "high": orange, "medium": yellow, "low": blue, "info": gray} {
		assert.Equal(t, want, severityColor(severity), severity)
	}
}
