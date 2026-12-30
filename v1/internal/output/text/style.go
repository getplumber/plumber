package text

import (
	"io"

	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"

	"github.com/getplumber/plumber/v1/internal/catalog"
	"github.com/getplumber/plumber/v1/internal/grade"
)

const (
	red    = lipgloss.Color("#FF4D4F")
	orange = lipgloss.Color("#FF8C42")
	yellow = lipgloss.Color("#F2C744")
	blue   = lipgloss.Color("#4FACF7")
	green  = lipgloss.Color("#5BC976")
	teal   = lipgloss.Color("#09C3C3")
	gray   = lipgloss.Color("#6C7280")
)

type palette struct {
	renderer *lipgloss.Renderer
}

func newPalette(profile termenv.Profile) palette {
	r := lipgloss.NewRenderer(io.Discard)
	r.SetColorProfile(profile)
	return palette{renderer: r}
}

func (p palette) paint(color lipgloss.Color, text string) string {
	return p.renderer.NewStyle().Foreground(color).Render(text)
}

func (p palette) strong(color lipgloss.Color, text string) string {
	return p.renderer.NewStyle().Foreground(color).Bold(true).Render(text)
}

func (p palette) bold(text string) string {
	return p.renderer.NewStyle().Bold(true).Render(text)
}

func gradeColor(g grade.Grade) lipgloss.Color {
	switch g {
	case grade.A, grade.B:
		return green
	case grade.C:
		return yellow
	case grade.D:
		return orange
	case grade.E:
		return red
	}
	return red
}

func severityColor(severity string) lipgloss.Color {
	switch severity {
	case catalog.SeverityCritical:
		return red
	case catalog.SeverityHigh:
		return orange
	case catalog.SeverityMedium:
		return yellow
	case catalog.SeverityLow:
		return blue
	}
	return gray
}
