package config

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"reflect"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	plumberconfig "github.com/getplumber/plumber/v1/internal/config"
	"github.com/getplumber/plumber/v1/internal/jsonkey"
)

type generateCommand struct {
	output    string
	force     bool
	providers []string
}

const stdout = "-"

var providerKeys = []string{"github", "gitlab", "mise"}

func newGenerateCmd() *cobra.Command {
	c := &generateCommand{}

	generateCmd := &cobra.Command{
		Use:   "generate",
		Short: "Write the built-in default to a configuration file",
		Long: `Generate writes the built-in default configuration to a file, with every key
and its default value. A file is read on top of the built-in default, so you
can delete the keys you don't change. --providers keeps only the sections of
the providers it names.

Examples:
  plumber config generate
  plumber config generate --output my-plumber.yaml
  plumber config generate -o - --providers gitlab
  plumber config generate --providers github,mise
  plumber config generate --force`,
		Args: cobra.NoArgs,
		RunE: c.run,
	}

	generateCmd.Flags().StringVarP(&c.output, "output", "o", plumberconfig.DefaultFile, "Path of the file to write, or - for stdout")
	generateCmd.Flags().BoolVarP(&c.force, "force", "f", false, "Overwrite the file if it exists")
	generateCmd.Flags().StringSliceVar(&c.providers, "providers", providerKeys, "Providers whose section to write")
	_ = generateCmd.RegisterFlagCompletionFunc("providers", cobra.FixedCompletions(providerKeys, cobra.ShellCompDirectiveNoFileComp)) //nolint:errcheck // the flag is defined on the line above

	return generateCmd
}

func (c *generateCommand) run(cmd *cobra.Command, _ []string) error {
	for _, p := range c.providers {
		if !slices.Contains(providerKeys, p) {
			return fmt.Errorf("unknown provider %q (want %s)", p, strings.Join(providerKeys, ", "))
		}
	}
	data, err := encode(plumberconfig.Default(), c.providers)
	if err != nil {
		return err
	}
	if c.output == stdout {
		_, err = cmd.OutOrStdout().Write(data)
		return err
	}
	err = writeConfig(c.output, data, c.force)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Generated %s from the built-in default.\n", c.output)
	return err
}

func writeConfig(path string, data []byte, force bool) error {
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if force {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, 0o644) //nolint:gosec // a configuration file is meant to be committed and read by others
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s already exists: use --force to overwrite it", path)
	}
	if err != nil {
		return fmt.Errorf("write the configuration: %w", err)
	}
	_, err = f.Write(data)
	if err = errors.Join(err, f.Close()); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func encode(cfg *plumberconfig.Config, providers []string) ([]byte, error) {
	settings, err := settingsOf(reflect.ValueOf(cfg).Elem())
	if err != nil {
		return nil, fmt.Errorf("encode the configuration: %w", err)
	}
	for _, key := range providerKeys {
		if !slices.Contains(providers, key) {
			delete(settings, key)
		}
	}
	return plumberconfig.EncodeYAML(settings)
}

func settingsOf(v reflect.Value) (map[string]any, error) {
	settings := map[string]any{}
	for name, field := range jsonkey.Fields(v.Type()) {
		value, err := settingValue(v.FieldByIndex(field.Index))
		if err != nil {
			return nil, err
		}
		settings[name] = value
	}
	return settings, nil
}

func settingValue(v reflect.Value) (any, error) {
	if v.Kind() == reflect.Pointer && !v.IsNil() {
		v = v.Elem()
	}
	if v.Kind() == reflect.Struct && !v.Type().Implements(marshalerType) {
		return settingsOf(v)
	}
	data, err := json.Marshal(v.Interface())
	if err != nil {
		return nil, err
	}
	var value any
	err = json.Unmarshal(data, &value)
	return value, err
}
