package config

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"reflect"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/jsonkey"
	plumberconfig "github.com/getplumber/plumber/v1/pkg/config"
)

type generateCommand struct {
	cmd    *cobra.Command
	output string
	force  bool
}

func newGenerateCmd() *cobra.Command {
	c := &generateCommand{}

	generateCmd := &cobra.Command{
		Use:   "generate",
		Short: "Write the built-in default to a configuration file",
		Long: `Generate writes the built-in default configuration to a file, with every key
and its default value. A file is read on top of the built-in default, so you
can delete the keys you don't change.

Examples:
  plumber config generate
  plumber config generate --output my-plumber.yaml
  plumber config generate --force`,
		Args: cobra.NoArgs,
		RunE: c.run,
	}

	generateCmd.Flags().StringVarP(&c.output, "output", "o", plumberconfig.DefaultFile, "Path of the file to write")
	generateCmd.Flags().BoolVarP(&c.force, "force", "f", false, "Overwrite the file if it exists")

	c.cmd = generateCmd

	return c.cmd
}

func (c *generateCommand) run(cmd *cobra.Command, _ []string) error {
	data, err := encode(plumberconfig.Default())
	if err != nil {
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

func encode(cfg *plumberconfig.Config) ([]byte, error) {
	node, err := yamlNode("", reflect.ValueOf(cfg).Elem())
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := errors.Join(enc.Encode(node), enc.Close()); err != nil {
		return nil, fmt.Errorf("encode the configuration: %w", err)
	}
	return b.Bytes(), nil
}

func yamlNode(key string, v reflect.Value) (*yaml.Node, error) {
	if v.Kind() == reflect.Pointer && !v.IsNil() && v.Elem().Kind() == reflect.Struct {
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct || v.Type().Implements(marshalerType) {
		return leafNode(key, v)
	}
	node := &yaml.Node{Kind: yaml.MappingNode}
	for name, field := range jsonkey.Fields(v.Type()) {
		value, err := yamlNode(jsonkey.Join(key, name), v.FieldByIndex(field.Index))
		if err != nil {
			return nil, err
		}
		node.Content = append(node.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: name}, value)
	}
	return node, nil
}

func leafNode(key string, v reflect.Value) (*yaml.Node, error) {
	data, err := json.Marshal(v.Interface(), json.Deterministic(true))
	if err != nil {
		return nil, fmt.Errorf("encode %s: %w", key, err)
	}
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		return nil, fmt.Errorf("encode %s: %w", key, err)
	}
	var node yaml.Node
	if err := node.Encode(value); err != nil {
		return nil, fmt.Errorf("encode %s: %w", key, err)
	}
	return &node, nil
}
