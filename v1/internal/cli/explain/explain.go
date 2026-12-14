package explain

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/getplumber/plumber/v1/pkg/config"
	"github.com/getplumber/plumber/v1/pkg/config/control"
)

const (
	textWidth   = 74
	issuePrefix = "ISSUE-"
	indent      = "                "
	listHint    = "run 'plumber explain --list' to see the controls"
	rule        = "────────────────────────────────────────────────────────────"
)

type explainOptions struct {
	List bool
}

type explainCommand struct {
	cmd  *cobra.Command
	opts explainOptions
}

func NewCmd() *cobra.Command {
	c := &explainCommand{}

	explainCmd := &cobra.Command{
		Use:   "explain <control>",
		Short: "Show a control and every issue code it can raise",
		Long: `Display a control of Plumber: what it checks, and every issue code it can
raise, with its severity, the setting of .plumber.yaml that turns it on, its
description, its remediation and its documentation link.

Use --list to see all available controls.

Examples:
  plumber explain container
  plumber explain --list`,
		Args:              c.readArgs,
		ValidArgsFunction: c.completeControl,
		RunE:              c.run,
	}

	fs := explainCmd.Flags()
	fs.SortFlags = false

	fs.BoolVar(&c.opts.List, "list", false, "List all available controls")

	c.cmd = explainCmd

	return c.cmd
}

func (c *explainCommand) run(cmd *cobra.Command, args []string) error {
	controls := allControls()
	if c.opts.List {
		return writeList(cmd.OutOrStdout(), controls)
	}
	ctrl, ok := lookup(controls, args[0])
	if !ok {
		if name, code, found := controlOf(controls, args[0]); found {
			return fmt.Errorf("%s belongs to control %s; run 'plumber explain %s'", code, name, name)
		}
		return fmt.Errorf("unknown control %s; %s", args[0], listHint)
	}
	return writeControl(cmd.OutOrStdout(), ctrl)
}

func (c *explainCommand) readArgs(_ *cobra.Command, args []string) error {
	switch {
	case c.opts.List && len(args) > 0:
		return fmt.Errorf("explain --list takes no control (got %s)", arguments(len(args)))
	case !c.opts.List && len(args) != 1:
		return fmt.Errorf("explain takes one control (got %s); %s", arguments(len(args)), listHint)
	}
	return nil
}

func arguments(n int) string {
	if n == 1 {
		return "1 argument"
	}
	return fmt.Sprintf("%d arguments", n)
}

func (c *explainCommand) completeControl(_ *cobra.Command, args []string, _ string) ([]string, cobra.ShellCompDirective) {
	if c.opts.List || len(args) > 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	return controlNames(allControls()), cobra.ShellCompDirectiveNoFileComp
}

func allControls() []control.Control {
	controls := config.NewCatalog("").Controls
	for _, c := range controls {
		slices.SortFunc(c.Issues, func(a, b control.Issue) int { return cmp.Compare(codeNumber(a.Code), codeNumber(b.Code)) })
	}
	slices.SortFunc(controls, func(a, b control.Control) int { return cmp.Compare(a.Name, b.Name) })
	return controls
}

func codeNumber(code string) int {
	n, err := strconv.Atoi(strings.TrimPrefix(code, issuePrefix))
	if err != nil {
		return 0
	}
	return n
}

func lookup(controls []control.Control, name string) (control.Control, bool) {
	name = strings.TrimSpace(name)
	i := slices.IndexFunc(controls, func(c control.Control) bool { return strings.EqualFold(c.Name, name) })
	if i < 0 {
		return control.Control{}, false
	}
	return controls[i], true
}

func controlOf(controls []control.Control, arg string) (name, code string, ok bool) {
	code = issuePrefix + strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(arg)), issuePrefix)
	for _, c := range controls {
		if slices.ContainsFunc(c.Issues, func(issue control.Issue) bool { return issue.Code == code }) {
			return c.Name, code, true
		}
	}
	return "", "", false
}

func controlNames(controls []control.Control) []string {
	names := make([]string, 0, len(controls))
	for _, c := range controls {
		names = append(names, c.Name)
	}
	return names
}

func providers(c control.Control) []string {
	all := []string{}
	for _, issue := range c.Issues {
		all = append(all, issue.Providers...)
	}
	slices.Sort(all)
	return slices.Compact(all)
}

func writeList(w io.Writer, controls []control.Control) error {
	width := 0
	for _, c := range controls {
		width = max(width, len(c.Name))
	}
	var b strings.Builder
	for _, c := range controls {
		fmt.Fprintf(&b, "%-*s  %s\n", width, c.Name, c.Description)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func writeControl(w io.Writer, c control.Control) error {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s\nProviders: %s\n\n", c.Name, c.Description, strings.Join(providers(c), ", "))
	for i, issue := range c.Issues {
		if i > 0 {
			b.WriteString(rule + "\n")
		}
		fmt.Fprintf(&b, "%s  %s  %s\n", issue.Code, issue.Severity, issue.Title)
		fmt.Fprintf(&b, "  Setting:      %s (%s)\n", issue.Setting, strings.Join(issue.Providers, ", "))
		fmt.Fprintf(&b, "  Description:  %s\n", wrap(issue.Description))
		fmt.Fprintf(&b, "  Remediation:  %s\n", wrap(issue.Remediation))
		fmt.Fprintf(&b, "  Docs:         %s\n", issue.DocURL)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func wrap(text string) string {
	width := textWidth - len(indent)
	var lines []string
	line := ""
	for word := range strings.FieldsSeq(text) {
		switch {
		case line == "":
			line = word
		case len(line)+1+len(word) > width:
			lines = append(lines, line)
			line = word
		default:
			line += " " + word
		}
	}
	if line != "" {
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n"+indent)
}
