// Package version is the version command.
package version

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/spf13/cobra"
)

type BuildInfo struct {
	GoVersion string `json:"goVersion"`
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	Date      string `json:"date"`
}

func (b BuildInfo) String() string {
	return fmt.Sprintf("plumber has version %s built with %s from %s on %s",
		b.Version, b.GoVersion, b.Commit, b.Date)
}

type versionOptions struct {
	JSON  bool
	Short bool
}

type versionCommand struct {
	cmd  *cobra.Command
	opts versionOptions

	info BuildInfo
}

func NewCmd(info BuildInfo) *cobra.Command {
	c := &versionCommand{info: info}

	versionCmd := &cobra.Command{
		Use:   "version",
		Short: "Display the plumber version",
		Args:  cobra.NoArgs,
		RunE:  c.execute,
	}

	fs := versionCmd.Flags()
	fs.SortFlags = false

	fs.BoolVar(&c.opts.JSON, "json", false, "Display as JSON")
	fs.BoolVar(&c.opts.Short, "short", false, "Display only the version number")

	c.cmd = versionCmd

	return c.cmd
}

func (c *versionCommand) execute(cmd *cobra.Command, _ []string) error {
	out := cmd.OutOrStdout()
	switch {
	case c.opts.JSON:
		return json.NewEncoder(out).Encode(c.info)
	case c.opts.Short:
		_, err := fmt.Fprintln(out, c.info.Version)
		return err
	default:
		return printVersion(out, c.info)
	}
}

func printVersion(w io.Writer, info BuildInfo) error {
	_, err := fmt.Fprintln(w, info.String())
	return err
}
