package config

import (
	"errors"
	"fmt"
	"io/fs"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"

	plumberconfig "github.com/getplumber/plumber/v1/pkg/config"
)

const DefaultFile = ".plumber.yaml"

func AddConfigFlag(flags *pflag.FlagSet, path *string) {
	flags.StringVarP(path, "config", "c", DefaultFile, "Path to the configuration file")
}

func Load(v *viper.Viper, path string, required bool) (*plumberconfig.Config, error) {
	cfg := plumberconfig.Default()
	settings, err := plumberconfig.Read(path)
	switch {
	case !required && errors.Is(err, fs.ErrNotExist):
		return cfg, nil
	case err != nil:
		return nil, err
	}
	if err := v.MergeConfigMap(settings); err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if err := plumberconfig.Decode(v.AllSettings(), cfg); err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return cfg, nil
}
