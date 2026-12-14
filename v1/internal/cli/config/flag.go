package config

import (
	"github.com/spf13/pflag"

	plumberconfig "github.com/getplumber/plumber/v1/pkg/config"
)

func AddConfigFlag(fs *pflag.FlagSet, path *string) {
	fs.StringVarP(path, "config", "c", "", "Path to the configuration file (default "+plumberconfig.DefaultFile+", or PLUMBER_CONFIG)")
}
