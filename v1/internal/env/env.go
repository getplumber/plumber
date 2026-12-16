package env

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/go-viper/mapstructure/v2"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"

	"github.com/getplumber/plumber/v1/pkg/config"
)

type LoaderOptions struct {
	Config string
}

type Env struct {
	v     *viper.Viper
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

func (e *Env) Load(opts LoaderOptions) (*config.Config, string, error) {
	path, err := e.Find(opts.Config)
	if err != nil {
		return nil, "", err
	}
	if err := e.read(path); err != nil {
		return nil, "", err
	}
	bound := map[string]*pflag.Flag{}
	for key, f := range e.flags {
		if !f.Changed || f.Value.String() == "" {
			continue
		}
		if err := e.v.BindPFlag(key, f); err != nil {
			return nil, "", fmt.Errorf("bind --%s: %w", f.Name, err)
		}
		bound[key] = f
	}
	cfg := config.Default()
	if err := e.v.Unmarshal(cfg, config.DecoderConfig); err != nil {
		if de, ok := errors.AsType[*mapstructure.DecodeError](err); ok {
			if f, ok := bound[de.Name()]; ok {
				return nil, "", fmt.Errorf("--%s: %w", f.Name, de.Unwrap())
			}
		}
		if path == "" {
			return nil, "", fmt.Errorf("decode the configuration: %w", err)
		}
		return nil, "", fmt.Errorf("read %s: decode the configuration: %w", path, err)
	}
	return cfg, path, nil
}

func (e *Env) InFile(key string) bool {
	return e.v.InConfig(key)
}

func (e *Env) read(path string) error {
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
	return nil
}

func (*Env) Find(flag string) (string, error) {
	if flag != "" {
		return flag, nil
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
