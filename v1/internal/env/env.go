package env

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/spf13/viper"
	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/pkg/config"
)

const ConfigKey = "config"

func New() *viper.Viper {
	v := viper.New()
	v.SetEnvPrefix("plumber")
	v.AutomaticEnv()
	return v
}

func Load(v *viper.Viper, flag string) (*config.Config, error) {
	named := cmp.Or(flag, v.GetString(ConfigKey))
	path := cmp.Or(named, config.DefaultFile)
	data, err := os.ReadFile(path) //nolint:gosec // the user names the file, with -c or PLUMBER_CONFIG
	switch {
	case named == "" && errors.Is(err, fs.ErrNotExist):
		return config.Default(), nil
	case err != nil:
		return nil, fmt.Errorf("read the configuration: %w", err)
	}
	var settings map[string]any
	if err = yaml.Unmarshal(data, &settings); err != nil {
		return nil, fmt.Errorf("read %s: parse the configuration: %w", path, err)
	}
	cfg, err := config.New(settings)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return cfg, nil
}
