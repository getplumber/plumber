package flag

import (
	"io"
	"os"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"golang.org/x/term"

	"github.com/getplumber/plumber/v1/pkg/config"
)

const noColorName = "no-color"

func AddConfig(fs *pflag.FlagSet, path *string) {
	fs.StringVarP(path, "config", "c", "", "Path to the configuration file (default: PLUMBER_CONFIG, else "+config.DefaultFile+" in the working directory or a parent)")
}

func AddNoColor(fs *pflag.FlagSet, noColor *bool) {
	fs.BoolVar(noColor, noColorName, false, "Print without colors (default: colors only on a terminal)")
}

func UseColor(cmd *cobra.Command, w io.Writer) bool {
	if noColor, err := cmd.Flags().GetBool(noColorName); err == nil && noColor {
		return false
	}
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}
