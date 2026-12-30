package analyze

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/plan"
	"github.com/getplumber/plumber/v1/internal/provider"
	"github.com/getplumber/plumber/v1/internal/workspace"
)

func (c *analyzeCommand) newPlan(cmd *cobra.Command, args []string, analyzers []analyzer.Analyzer) (*plan.Plan, error) {
	o := plan.Options{Log: *c.log, Analyzers: analyzers, Environment: environment(os.Environ()), Only: c.opts.Controls, Skip: c.opts.SkipControls}
	if c.opts.Offline {
		ws, err := c.offlineWorkspace(cmd, args)
		if err != nil {
			return nil, err
		}
		o.Workspace, c.target = ws, "local files"
		return plan.New(cmd.Context(), o)
	}
	p, err := c.remoteProvider(cmd, args, analyzers)
	if err != nil {
		return nil, err
	}
	o.Provider, o.Workspace = p, workspace.NewClone(*c.log, p)
	return plan.New(cmd.Context(), o)
}

func environment(pairs []string) map[string]string {
	out := make(map[string]string, len(pairs))
	for _, pair := range pairs {
		if name, value, ok := strings.Cut(pair, "="); ok && name != "" {
			out[name] = value
		}
	}
	return out
}

func (c *analyzeCommand) offlineWorkspace(cmd *cobra.Command, args []string) (workspace.Workspace, error) {
	if err := offlineUsage(args, c.opts.Ref, c.opts.Provider); err != nil {
		return nil, err
	}
	dir, err := offlineRoot(cmd.Context())
	if err != nil {
		return nil, err
	}
	ws, err := workspace.OpenDir(dir)
	if err != nil {
		return nil, fmt.Errorf("--offline can't read %s: %w", dir, err)
	}
	return ws, nil
}

func (c *analyzeCommand) remoteProvider(cmd *cobra.Command, args []string, analyzers []analyzer.Analyzer) (provider.Provider, error) {
	if err := analyzer.CheckRemoteFlags(analyzers, cmd.Flags().Changed); err != nil {
		return nil, err
	}
	r, err := lookup(cmd.Context(), args, c.opts.Ref, c.opts.Provider, c.loader.InFile)
	if err != nil {
		return nil, err
	}
	c.target = r.String()
	return r.open(*c.log)
}
