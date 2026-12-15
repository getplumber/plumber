package env

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/viper"

	"github.com/getplumber/plumber/v1/pkg/config"
)

const configKey = "config"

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
	path, err := e.find(opts.Config)
	if err != nil {
		return nil, "", err
	}
	if path == "" {
		return config.Default(), "", nil
	}
	v := viper.New()
	v.SetConfigFile(path)
	v.SetConfigType("yaml")
	err = v.ReadInConfig()
	if err, ok := errors.AsType[viper.ConfigParseError](err); ok {
		return nil, "", fmt.Errorf("read %s: parse the configuration: %w", path, err.Unwrap())
	}
	if err != nil {
		return nil, "", fmt.Errorf("read the configuration: %w", err)
	}
	if err := config.Check(v.AllSettings(), v.InConfig); err != nil {
		return nil, "", fmt.Errorf("read %s: %w", path, err)
	}
	cfg := config.Default()
	if err := v.Unmarshal(cfg, config.DecoderConfig); err != nil {
		return nil, "", fmt.Errorf("read %s: decode the configuration: %w", path, err)
	}
	return cfg, path, nil
}

func (e *Env) find(flag string) (string, error) {
	if path := cmp.Or(flag, e.v.GetString(configKey)); path != "" {
		return path, nil
	}
	dir, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("find the configuration: %w", err)
	}
	for {
		path := filepath.Join(dir, config.DefaultFile)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			return path, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", nil
		}
		dir = parent
	}
}
