package flag

import (
	"github.com/spf13/pflag"

	"github.com/getplumber/plumber/v1/pkg/config"
)

func AddConfig(fs *pflag.FlagSet, path *string) {
	fs.StringVarP(path, "config", "c", "", "Path to the configuration file (default: PLUMBER_CONFIG, else "+config.DefaultFile+" in the working directory or a parent)")
}
