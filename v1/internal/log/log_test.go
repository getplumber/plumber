package log

import (
	"bytes"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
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
		level string
		color bool
		want  want
	}{
		{name: "unset", color: true, want: want{log: colorInfo + colorWarn + colorError}},
		{name: "no color", want: want{log: plain}},
		{name: "debug", level: "debug", color: true, want: want{log: colorDebug + colorInfo + colorWarn + colorError}},
		{name: "error", level: "error", color: true, want: want{log: colorError}},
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

func TestLevel(t *testing.T) {
	t.Parallel()
	type want struct {
		level zerolog.Level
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
		{name: "unset is info", value: "", want: want{level: zerolog.InfoLevel}},
		{name: "trace is not a level of the CLI", value: "trace", want: want{level: zerolog.InfoLevel}},
		{name: "unknown is info", value: "nope", want: want{level: zerolog.InfoLevel}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.level, level(tt.value))
		})
	}
}
