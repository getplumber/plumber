package env

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"

	"github.com/getplumber/plumber/v1/pkg/config"
)

const configEnv = "PLUMBER_CONFIG"

type LoaderOptions struct {
	Config   string
	NoConfig bool
}

type Env struct {
	v     *viper.Viper
	file  *viper.Viper
	flags map[string]*pflag.Flag
}

func New() *Env {
	v := viper.New()
	v.SetConfigType("yaml")
	return &Env{v: v, flags: map[string]*pflag.Flag{}}
}

func (e *Env) BindFlag(key string, f *pflag.Flag) {
	e.flags[key] = f
}

func (e *Env) BindEnv(key, name string) {
	_ = e.v.BindEnv(key, name) //nolint:errcheck // viper fails only when no key is given
}

func (e *Env) InFile(key string) bool {
	return e.file != nil && e.file.InConfig(key)
}

func (e *Env) Load(opts LoaderOptions) (*config.Config, string, error) {
	var path string
	if !opts.NoConfig {
		found, err := e.Find(opts.Config)
		if err != nil {
			return nil, "", err
		}
		path = found
	}
	if err := e.read(path); err != nil {
		return nil, "", err
	}
	for key, f := range e.flags {
		if !f.Changed || f.Value.String() == "" {
			continue
		}
		if err := e.v.BindPFlag(key, f); err != nil {
			return nil, "", fmt.Errorf("bind --%s: %w", f.Name, err)
		}
	}
	cfg := config.Default()
	if err := e.v.Unmarshal(cfg, config.DecoderConfig); err != nil {
		if path == "" {
			return nil, "", fmt.Errorf("decode the configuration: %w", err)
		}
		return nil, "", fmt.Errorf("read %s: decode the configuration: %w", path, err)
	}
	return cfg, path, nil
}

func (e *Env) read(path string) error {
	e.file = nil
	if path == "" {
		return e.v.ReadConfig(strings.NewReader(""))
	}
	data, err := os.ReadFile(path) //nolint:gosec // the user names the configuration file to read
	if err != nil {
		return fmt.Errorf("read the configuration: %w", err)
	}
	file := viper.New()
	file.SetConfigType("yaml")
	err = file.ReadConfig(bytes.NewReader(data))
	if err, ok := errors.AsType[viper.ConfigParseError](err); ok {
		return fmt.Errorf("read %s: parse the configuration: %w", path, err.Unwrap())
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if err := config.Check(file.AllSettings(), file.InConfig); err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if err := e.v.ReadConfig(bytes.NewReader(data)); err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	e.file = file
	return nil
}

func (*Env) Find(flag string) (string, error) {
	if path := cmp.Or(flag, os.Getenv(configEnv)); path != "" {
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
