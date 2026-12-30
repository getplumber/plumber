package config

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"

	"github.com/spf13/cobra"

	"github.com/getplumber/plumber/v1/internal/cli/flag"
	plumberconfig "github.com/getplumber/plumber/v1/internal/config"
	"github.com/getplumber/plumber/v1/internal/config/loader"
	"github.com/getplumber/plumber/v1/internal/jsonkey"
)

const (
	colorReset = "\033[0m"
	colorRed   = "\033[31m"
	colorGreen = "\033[32m"
)

var marshalerType = reflect.TypeFor[json.Marshaler]()

type diffCommand struct {
	cmd    *cobra.Command
	config string
	loader *loader.Loader
}

type change struct {
	key  string
	from string
	to   string
}

func newDiffCmd() *cobra.Command {
	c := &diffCommand{loader: loader.New()}

	diffCmd := &cobra.Command{
		Use:   "diff",
		Short: "Show what a configuration file changes from the built-in default",
		Long: `Diff reads a configuration file on top of the built-in default and prints each
key whose value differs from the default, with the default value and the value
of the file. A key the file leaves out keeps its default, so it isn't listed.

On a terminal, the default value is red and the value of the file green.

Examples:
  plumber config diff
  plumber config diff -c custom-plumber.yaml
  plumber config diff --no-color`,
		Args: cobra.NoArgs,
		RunE: c.run,
	}

	flag.AddConfig(diffCmd.Flags(), &c.config)

	c.cmd = diffCmd

	return c.cmd
}

func (c *diffCommand) run(cmd *cobra.Command, _ []string) error {
	cfg, path, err := load(c.loader, c.config)
	if err != nil {
		return err
	}
	changes, err := diff(plumberconfig.Default(), cfg)
	if err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	return printDiff(out, path, changes, flag.UseColor(cmd, out))
}

func printDiff(w io.Writer, path string, changes []change, color bool) error {
	var b strings.Builder
	switch len(changes) {
	case 0:
		fmt.Fprintf(&b, "%s changes nothing from the default.\n", path)
	case 1:
		fmt.Fprintf(&b, "%s changes 1 key from the default:\n", path)
	default:
		fmt.Fprintf(&b, "%s changes %d keys from the default:\n", path, len(changes))
	}
	red, green, reset := "", "", ""
	if color {
		red, green, reset = colorRed, colorGreen, colorReset
	}
	for _, ch := range changes {
		fmt.Fprintf(&b, "  %s: %s%s%s → %s%s%s\n", ch.key, red, ch.from, reset, green, ch.to, reset)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func diff(base, cfg *plumberconfig.Config) ([]change, error) {
	var changes []change
	if err := walk("", reflect.ValueOf(base).Elem(), reflect.ValueOf(cfg).Elem(), &changes); err != nil {
		return nil, err
	}
	return changes, nil
}

func walk(key string, base, cfg reflect.Value, changes *[]change) error {
	if base.Kind() == reflect.Pointer {
		if base.Type().Elem().Kind() != reflect.Struct {
			return compare(key, base, cfg, changes)
		}
		return walk(key, deref(base), deref(cfg), changes)
	}
	if base.Kind() != reflect.Struct || base.Type().Implements(marshalerType) {
		return compare(key, base, cfg, changes)
	}
	for name, field := range jsonkey.Fields(base.Type()) {
		if err := walk(jsonkey.Join(key, name), base.FieldByIndex(field.Index), cfg.FieldByIndex(field.Index), changes); err != nil {
			return err
		}
	}
	return nil
}

func deref(v reflect.Value) reflect.Value {
	if v.IsNil() {
		return reflect.New(v.Type().Elem()).Elem()
	}
	return v.Elem()
}

func compare(key string, base, cfg reflect.Value, changes *[]change) error {
	from, errFrom := json.Marshal(base.Interface(), json.Deterministic(true))
	to, errTo := json.Marshal(cfg.Interface(), json.Deterministic(true))
	if err := errors.Join(errFrom, errTo); err != nil {
		return fmt.Errorf("encode %s: %w", key, err)
	}
	if !bytes.Equal(from, to) {
		*changes = append(*changes, change{key: key, from: string(from), to: string(to)})
	}
	return nil
}
