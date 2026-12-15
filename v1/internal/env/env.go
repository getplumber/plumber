package env

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/viper"

	"github.com/getplumber/plumber/v1/pkg/config"
)

const ConfigKey = "config"

type LoaderOptions struct {
	Config   string
	NoConfig bool
}

type Env struct {
	v *viper.Viper
}

func New() *Env {
	v := viper.New()
	v.SetEnvPrefix("plumber")
	v.AutomaticEnv()
	return &Env{v: v}
}

func (e *Env) Load(opts LoaderOptions) (*config.Config, string, error) {
	if opts.NoConfig {
		return config.Default(), "", nil
	}
	if err := e.find(cmp.Or(opts.Config, e.v.GetString(ConfigKey))); err != nil {
		return nil, "", err
	}
	err := e.v.ReadInConfig()
	if _, ok := errors.AsType[viper.ConfigFileNotFoundError](err); ok {
		return config.Default(), "", nil
	}
	path := e.v.ConfigFileUsed()
	if err, ok := errors.AsType[viper.ConfigParseError](err); ok {
		return nil, "", fmt.Errorf("read %s: parse the configuration: %w", path, err.Unwrap())
	}
	if err != nil {
		return nil, "", fmt.Errorf("read the configuration: %w", err)
	}
	if err := config.Check(e.v.AllSettings(), e.v.InConfig); err != nil {
		return nil, "", fmt.Errorf("read %s: %w", path, err)
	}
	cfg := config.Default()
	if err := e.v.Unmarshal(cfg, config.DecoderConfig); err != nil {
		return nil, "", fmt.Errorf("read %s: decode the configuration: %w", path, err)
	}
	return cfg, path, nil
}

func (e *Env) find(path string) error {
	if path != "" {
		e.v.SetConfigFile(path)
		e.v.SetConfigType("yaml")
		return nil
	}
	dir, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("find the configuration: %w", err)
	}
	e.v.SetConfigName(strings.TrimSuffix(config.DefaultFile, ".yaml"))
	for {
		e.v.AddConfigPath(dir)
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil
		}
		dir = parent
	}
}
