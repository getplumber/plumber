package secrets

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/report"
)

func TestBudget(t *testing.T) {
	t.Parallel()
	type want struct {
		within   bool
		degraded []report.Degradation
	}
	tests := []struct {
		name  string
		texts []string
		want  want
	}{
		{name: "within", texts: []string{"a", "b"}, want: want{within: true}},
		{name: "over", texts: []string{strings.Repeat("a", maxFileText), "b"}, want: want{degraded: []report.Degradation{{Subject: "the calls of ci.yml", Reason: "the file has too many of them"}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc := &document.Document{Degraded: &analyzer.Degraded{}}
			spent := budget{}
			got := want{within: spent.spend("ci.yml", tt.texts...)}
			spent.report(doc, "the calls")
			got.degraded = doc.Degraded.List()
			assert.Equal(t, tt.want, got)
		})
	}
}
