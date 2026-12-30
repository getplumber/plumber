package plan

import (
	"bytes"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/check"
)

func TestWarnOffline(t *testing.T) {
	t.Parallel()
	line := func(text string) string { return `{"level":"warn","message":"github: offline, ` + text + `"}` + "\n" }
	type want struct {
		logs string
	}
	tests := []struct {
		name        string
		environment map[string]string
		checks      []check.Check
		want        want
	}{
		{name: "nothing to say", checks: []check.Check{{}}},
		{
			name:   "the same notice once",
			checks: []check.Check{check.Check{}.WarnsOffline("a").WarnsOffline("b"), check.Check{}.WarnsOffline("a")},
			want:   want{logs: line("a") + line("b")},
		},
		{
			name:        "one variable of two is set",
			environment: map[string]string{"X": "1"},
			checks:      []check.Check{check.Check{}.WarnsOffline("a", "X", "Y")},
			want:        want{logs: line("a")},
		},
		{
			name:        "every variable is set",
			environment: map[string]string{"X": "1", "Y": "1"},
			checks:      []check.Check{check.Check{}.WarnsOffline("a", "X", "Y")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			warnOffline(analyzer.Input{Log: zerolog.New(&logs), Environment: tt.environment}, "github", []check.Control{{Checks: tt.checks}})
			assert.Equal(t, tt.want.logs, logs.String())
		})
	}
}
