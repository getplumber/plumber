package log

import (
	"bytes"
	"testing"

	"github.com/rs/zerolog"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
)

const (
	colorDebug = "DBG debug\n"
	colorInfo  = "\x1b[32mINF\x1b[0m \x1b[1minfo\x1b[0m\n"
	colorWarn  = "\x1b[33mWRN\x1b[0m \x1b[1mwarn\x1b[0m\n"
	colorError = "\x1b[31mERR\x1b[0m \x1b[1merror\x1b[0m\n"
)

func setLevel(t *testing.T, value string) {
	t.Helper()
	viper.Set("log_level", value)
	t.Cleanup(viper.Reset)
}

func TestNew(t *testing.T) { //nolint:paralleltest // writes the global viper
	type want struct {
		log string
	}
	tests := []struct {
		name  string
		level string
		want  want
	}{
		{name: "unset", want: want{log: colorInfo + colorWarn + colorError}},
		{name: "debug", level: "debug", want: want{log: colorDebug + colorInfo + colorWarn + colorError}},
		{name: "error", level: "error", want: want{log: colorError}},
	}
	for _, tt := range tests { //nolint:paralleltest // writes the global viper
		t.Run(tt.name, func(t *testing.T) {
			setLevel(t, tt.level)
			var out bytes.Buffer
			logger := New(&out)
			logger.Debug().Msg("debug")
			logger.Info().Msg("info")
			logger.Warn().Msg("warn")
			logger.Error().Msg("error")
			assert.Equal(t, tt.want.log, out.String())
		})
	}
}

func TestLevel(t *testing.T) { //nolint:paralleltest // writes the global viper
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
	for _, tt := range tests { //nolint:paralleltest // writes the global viper
		t.Run(tt.name, func(t *testing.T) {
			setLevel(t, tt.value)
			assert.Equal(t, tt.want.level, level())
		})
	}
}
