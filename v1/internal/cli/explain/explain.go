// Package explain is the explain command.
package explain

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/getplumber/plumber/v1/internal/analyzer/registry"
	"github.com/getplumber/plumber/v1/internal/catalog"
	"github.com/getplumber/plumber/v1/internal/catalog/builtin"
)

const (
	textWidth = 74
	oldPrefix = "ISSUE-"
	indent    = "                "
	listHint  = "run 'plumber explain --list' to see the controls"
	rule      = "────────────────────────────────────────────────────────────"
)

type explainOptions struct {
	List bool
}

type explainCommand struct {
	opts explainOptions
}

func NewCmd() *cobra.Command {
	c := &explainCommand{}

	explainCmd := &cobra.Command{
		Use:   "explain <control>",
		Short: "Show a control and every issue code it can raise",
		Long: `Display a control of Plumber: what it checks, the rights it needs from the
token, and every issue code it can raise, with the setting of .plumber.yaml
that turns it on, its description, its remediation and its documentation link.

A check without a needed right doesn't run, except that GitLab shows a policy
project the token can't read as missing. Without an optional one it runs,
but it can miss a finding or say less about it.

A right covers the repository, and the private actions, includes and components
it imports. The attack paths of any control also read the states of the
workflows on GitHub (Actions: read), and the CI/CD variables on GitLab
(Maintainer role).

A control is named by its path in .plumber.yaml, such as gitlab.ci.image. The
path of a check, such as gitlab.ci.image.forbidden_tags, shows that check only.
The path of a group, such as gitlab.ci or mise, lists its controls. Use --list to
see all available controls, by analyzer.

Examples:
  plumber explain gitlab.ci.image
  plumber explain github.workflow.run.script_injection
  plumber explain github.workflow
  plumber explain --list`,
		Args:              c.readArgs,
		ValidArgsFunction: c.completeControl,
		RunE:              c.run,
	}

	fs := explainCmd.Flags()
	fs.SortFlags = false

	fs.BoolVar(&c.opts.List, "list", false, "List all available controls, by analyzer")

	return explainCmd
}

func (c *explainCommand) run(cmd *cobra.Command, args []string) error {
	controls := allControls()
	if c.opts.List {
		return writeList(cmd.OutOrStdout(), controls)
	}
	name := strings.ToLower(strings.TrimSpace(args[0]))
	if group := controlsUnder(controls, name); len(group) > 0 {
		return writeList(cmd.OutOrStdout(), group)
	}
	ctrl, setting, ok := lookup(controls, name)
	if !ok {
		return lookupError(controls, args[0])
	}
	rights := registry.RightsOf(ctrl.Path())
	if setting == "" {
		return writeControl(cmd.OutOrStdout(), ctrl.Path()+": "+ctrl.Description, ctrl, rights)
	}
	ctrl.Issues = slices.DeleteFunc(ctrl.Issues, func(i catalog.Issue) bool { return i.Setting != setting })
	return writeControl(cmd.OutOrStdout(), name+": a check of "+ctrl.Path(), ctrl, rights.For(setting))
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

func allControls() []catalog.Control {
	controls := builtin.New("").Controls
	slices.SortFunc(controls, func(a, b catalog.Control) int { return cmp.Compare(a.Path(), b.Path()) })
	return controls
}

func controlsUnder(controls []catalog.Control, group string) []catalog.Control {
	return slices.DeleteFunc(slices.Clone(controls), func(c catalog.Control) bool { return !strings.HasPrefix(c.Path(), group+".") })
}

func lookup(controls []catalog.Control, name string) (ctrl catalog.Control, setting string, ok bool) {
	for _, c := range controls {
		if c.Path() == name {
			return c, "", true
		}
		setting, ok := strings.CutPrefix(name, c.Path()+".")
		if ok && slices.ContainsFunc(c.Issues, func(i catalog.Issue) bool { return i.Setting == setting }) {
			return c, setting, true
		}
	}
	return catalog.Control{}, "", false
}

func lookupError(controls []catalog.Control, arg string) error {
	code := strings.ToUpper(strings.TrimSpace(arg))
	old := oldPrefix + strings.TrimPrefix(code, oldPrefix)
	var codes []string
	first := ""
	for _, c := range controls {
		for _, issue := range c.Issues {
			switch {
			case issue.Code == code:
				return fmt.Errorf("%s belongs to %s; run 'plumber explain %s'", code, c.Path(), c.Path())
			case issue.OldCode == old:
				codes = append(codes, fmt.Sprintf("%s (%s)", issue.Code, c.Path()))
				first = cmp.Or(first, c.Path())
			}
		}
	}
	if len(codes) > 0 {
		return fmt.Errorf("%s is now %s; run 'plumber explain %s'", old, strings.Join(codes, " and "), first)
	}
	return fmt.Errorf("unknown control %s; %s", arg, listHint)
}

func controlNames(controls []catalog.Control) []string {
	names := make([]string, 0, len(controls))
	for _, c := range controls {
		names = append(names, c.Path())
	}
	return names
}

func writeList(w io.Writer, controls []catalog.Control) error {
	width := 0
	for _, c := range controls {
		width = max(width, len(c.Path()))
	}
	var out strings.Builder
	analyzer := ""
	for _, c := range controls {
		if c.Analyzer != analyzer {
			if analyzer != "" {
				out.WriteString("\n")
			}
			analyzer = c.Analyzer
			fmt.Fprintf(&out, "%s:\n", analyzer)
		}
		fmt.Fprintf(&out, "  %-*s  %s\n", width, c.Path(), c.Description)
	}
	_, err := io.WriteString(w, out.String())
	return err
}

func writeControl(w io.Writer, title string, c catalog.Control, rights registry.Rights) error {
	var b strings.Builder
	b.WriteString(title + "\n\n")
	writeRights(&b, rights)
	for i, issue := range c.Issues {
		if i > 0 {
			b.WriteString(rule + "\n")
		}
		fmt.Fprintf(&b, "%s  %s\n", issue.Code, issue.Title)
		fmt.Fprintf(&b, "  Setting:      %s.%s\n", c.Path(), issue.Setting)
		fmt.Fprintf(&b, "  Description:  %s\n", wrap(issue.Description))
		fmt.Fprintf(&b, "  Remediation:  %s\n", wrap(issue.Remediation))
		fmt.Fprintf(&b, "  Docs:         %s\n", issue.DocURL)
		for i, id := range issue.Labels() {
			name := "Labels:"
			if i > 0 {
				name = ""
			}
			label, _ := catalog.LookupLabel(id)
			fmt.Fprintf(&b, "  %-12s  %s %s\n%16s%s\n", name, id, label.Name, "", label.URL)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func writeRights(b *strings.Builder, rights registry.Rights) {
	b.WriteString("Token rights:\n")
	if len(rights.Needed) == 0 {
		b.WriteString("  Needed:       only the right to read the files of the repository\n")
	}
	for _, kind := range []struct {
		label  string
		rights []registry.Right
	}{{"  Needed:       ", rights.Needed}, {"  Optional:     ", rights.Optional}} {
		label := kind.label
		for _, right := range kind.rights {
			fmt.Fprintf(b, "%s%s\n%sfor %s\n", label, wrap(right.Name), indent, wrap(strings.Join(right.Checks, ", ")))
			label = indent
		}
	}
	b.WriteString("\n")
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
