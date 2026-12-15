package log

import (
	"bytes"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	colorDebug = "DBG debug\n"
	colorInfo  = "\x1b[32mINF\x1b[0m \x1b[1minfo\x1b[0m\n"
	colorWarn  = "\x1b[33mWRN\x1b[0m \x1b[1mwarn\x1b[0m\n"
	colorError = "\x1b[31mERR\x1b[0m \x1b[1merror\x1b[0m\n"
	plain      = "INF info\nWRN warn\nERR error\n"
)

func TestNew(t *testing.T) {
	t.Parallel()
	type want struct {
		log string
	}
	tests := []struct {
		name  string
		level zerolog.Level
		color bool
		want  want
	}{
		{name: "info", level: zerolog.InfoLevel, color: true, want: want{log: colorInfo + colorWarn + colorError}},
		{name: "no color", level: zerolog.InfoLevel, want: want{log: plain}},
		{name: "debug", level: zerolog.DebugLevel, color: true, want: want{log: colorDebug + colorInfo + colorWarn + colorError}},
		{name: "error", level: zerolog.ErrorLevel, color: true, want: want{log: colorError}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			logger := New(&out, tt.level, tt.color)
			logger.Debug().Msg("debug")
			logger.Info().Msg("info")
			logger.Warn().Msg("warn")
			logger.Error().Msg("error")
			assert.Equal(t, tt.want.log, out.String())
		})
	}
}

func TestParseLevel(t *testing.T) {
	t.Parallel()
	type want struct {
		level zerolog.Level
		error string
	}
	tests := []struct {
		name  string
		value string
		want  want
	}{
		{name: "debug", value: "debug", want: want{level: zerolog.DebugLevel}},
		{name: "info", value: "info", want: want{level: zerolog.InfoLevel}},
		{name: "warn", value: "warn", want: want{level: zerolog.WarnLevel}},
		{name: "error", value: "error", want: want{level: zerolog.ErrorLevel}},
		{name: "upper case", value: "DEBUG", want: want{level: zerolog.DebugLevel}},
		{name: "mixed case", value: "Warn", want: want{level: zerolog.WarnLevel}},
		{name: "empty is info", value: "", want: want{level: zerolog.InfoLevel}},
		{name: "trace is not a level of the CLI", value: "trace", want: want{error: `"trace" is not a log level (want debug, info, warn or error)`}},
		{name: "unknown", value: "nope", want: want{error: `"nope" is not a log level (want debug, info, warn or error)`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseLevel(tt.value)
			if tt.want.error != "" {
				assert.EqualError(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.level, got)
		})
	}
}
