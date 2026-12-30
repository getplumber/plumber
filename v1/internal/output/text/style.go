package text

import (
	"io"

	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"

	"github.com/getplumber/plumber/v1/internal/config"
	"github.com/getplumber/plumber/v1/internal/config/control"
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

func gradeColor(grade config.Grade) lipgloss.Color {
	switch grade {
	case config.GradeA, config.GradeB:
		return green
	case config.GradeC:
		return yellow
	case config.GradeD:
		return orange
	case config.GradeE:
		return red
	}
	return red
}

func severityColor(severity string) lipgloss.Color {
	switch severity {
	case control.SeverityCritical:
		return red
	case control.SeverityHigh:
		return orange
	case control.SeverityMedium:
		return yellow
	case control.SeverityLow:
		return blue
	}
	return gray
}
