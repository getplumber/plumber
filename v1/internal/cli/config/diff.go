package config

import (
	"bytes"
	"cmp"
	"encoding/json/v2"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/getplumber/plumber/v1/internal/cli/flag"
	"github.com/getplumber/plumber/v1/internal/env"
	plumberconfig "github.com/getplumber/plumber/v1/pkg/config"
)

const (
	colorReset = "\033[0m"
	colorRed   = "\033[31m"
	colorGreen = "\033[32m"
)

var marshalerType = reflect.TypeFor[json.Marshaler]()

type diffCommand struct {
	cmd     *cobra.Command
	opts    env.LoaderOptions
	noColor bool
	env     *env.Env
}

type change struct {
	key  string
	from string
	to   string
}

func newDiffCmd() *cobra.Command {
	c := &diffCommand{env: env.New()}

	diffCmd := &cobra.Command{
		Use:   "diff",
		Short: "Show what a configuration file changes from the built-in default",
		Long: `Diff reads a configuration file on top of the built-in default and prints each
key whose value differs from the default, with the default value and the value
of the file. A key the file leaves out keeps its default, so it isn't listed.

Values are colored when the output is a terminal: the default in red, the
value of the file in green.

Examples:
  plumber config diff
  plumber config diff -c custom-plumber.yaml
  plumber config diff --no-color`,
		Args: cobra.NoArgs,
		RunE: c.run,
	}

	flag.AddConfig(diffCmd.Flags(), &c.opts.Config)
	diffCmd.Flags().BoolVar(&c.noColor, "no-color", false, "Print the diff without colors")

	c.cmd = diffCmd

	return c.cmd
}

func (c *diffCommand) run(cmd *cobra.Command, _ []string) error {
	cfg, path, err := load(c.env, c.opts)
	if err != nil {
		return err
	}
	changes, err := diff(plumberconfig.Default(), cfg)
	if err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	return printDiff(out, path, changes, !c.noColor && isTerminal(out))
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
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
	for _, ch := range changes {
		if color {
			fmt.Fprintf(&b, "  %s: %s%s%s → %s%s%s\n", ch.key, colorRed, ch.from, colorReset, colorGreen, ch.to, colorReset)
			continue
		}
		fmt.Fprintf(&b, "  %s: %s → %s\n", ch.key, ch.from, ch.to)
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
		if base.IsNil() && cfg.IsNil() {
			return nil
		}
		return walk(key, deref(base), deref(cfg), changes)
	}
	if base.Kind() != reflect.Struct || base.Type().Implements(marshalerType) {
		return compare(key, base, cfg, changes)
	}
	for field := range base.Type().Fields() {
		if !field.IsExported() && !field.Anonymous {
			continue
		}
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if name == "-" {
			continue
		}
		fieldKey := key
		if !field.Anonymous || name != "" {
			fieldKey = join(key, cmp.Or(name, field.Name))
		}
		if err := walk(fieldKey, base.FieldByIndex(field.Index), cfg.FieldByIndex(field.Index), changes); err != nil {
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
	from, err := json.Marshal(base.Interface(), json.Deterministic(true))
	if err != nil {
		return fmt.Errorf("encode %s: %w", key, err)
	}
	to, err := json.Marshal(cfg.Interface(), json.Deterministic(true))
	if err != nil {
		return fmt.Errorf("encode %s: %w", key, err)
	}
	if !bytes.Equal(from, to) {
		*changes = append(*changes, change{key: key, from: string(from), to: string(to)})
	}
	return nil
}

func join(prefix, name string) string {
	if prefix == "" {
		return name
	}
	return prefix + "." + name
}
