package log

import (
	"io"
	"strings"

	"github.com/rs/zerolog"
	"github.com/spf13/viper"
)

func New(w io.Writer, v *viper.Viper) zerolog.Logger {
	out := zerolog.ConsoleWriter{
		Out:          w,
		PartsExclude: []string{zerolog.TimestampFieldName},
	}
	return zerolog.New(out).Level(level(v))
}

func level(v *viper.Viper) zerolog.Level {
	switch strings.ToLower(v.GetString("log_level")) {
	case "debug":
		return zerolog.DebugLevel
	case "warn":
		return zerolog.WarnLevel
	case "error":
		return zerolog.ErrorLevel
	default:
		return zerolog.InfoLevel
	}
}
