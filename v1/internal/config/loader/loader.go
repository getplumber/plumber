// Package loader finds .plumber.yaml, reads it and applies the flags on top.
package loader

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

	"github.com/getplumber/plumber/v1/internal/config"
)

type Loader struct {
	v     *viper.Viper
	flags map[string]*pflag.Flag
}

func New() *Loader {
	v := viper.New()
	v.SetConfigType("yaml")
	return &Loader{v: v, flags: map[string]*pflag.Flag{}}
}

func (l *Loader) BindFlag(key string, f *pflag.Flag) {
	l.flags[key] = f
}

func (l *Loader) Load(file string) (*config.Config, string, error) {
	path, err := l.Find(file)
	if err != nil {
		return nil, "", err
	}
	if err := l.read(path); err != nil {
		return nil, "", err
	}
	bound := map[string]*pflag.Flag{}
	for key, f := range l.flags {
		if !f.Changed || f.Value.String() == "" {
			continue
		}
		if err := l.v.BindPFlag(key, f); err != nil {
			return nil, "", fmt.Errorf("bind --%s: %w", f.Name, err)
		}
		bound[key] = f
	}
	cfg := config.Default()
	if err := l.v.Unmarshal(cfg, config.DecoderConfig); err != nil {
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
	if err := cfg.Validate(); err != nil {
		return nil, "", fmt.Errorf("read %s: %w", path, err)
	}
	return cfg, path, nil
}

func (l *Loader) InFile(key string) bool {
	return l.v.InConfig(key)
}

func (l *Loader) read(path string) error {
	if path == "" {
		return l.v.ReadConfig(strings.NewReader(""))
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
	if err := config.ValidateFile(file.AllSettings(), file.InConfig); err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if err := l.v.ReadConfig(bytes.NewReader(data)); err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	return nil
}

func (*Loader) Find(flag string) (string, error) {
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
