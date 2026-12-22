package gitlab

import (
	"errors"
	"io/fs"
	"slices"

	"golang.org/x/sync/errgroup"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/capability"
	"github.com/getplumber/plumber/v1/internal/check"
)

const maxScriptBytes = 256 << 10

func fillScripts(in analyzer.Input, controls []check.Control, files fs.FS, doc *document.Document) {
	if slices.ContainsFunc(check.Needs(controls...), func(n check.Need) bool { return n.Name == need.Scripts.Name }) {
		doc.Scripts = readScripts(in, files, doc.CI)
	}
}

func readScripts(in analyzer.Input, files fs.FS, ci *model.Config) map[string][]string {
	paths := scriptPaths(ci)
	data := make([][]byte, len(paths))
	errs := make([]error, len(paths))
	var g errgroup.Group
	g.SetLimit(parallelReads)
	for i, path := range paths {
		g.Go(func() error {
			data[i], errs[i] = fs.ReadFile(files, path)
			return nil
		})
	}
	_ = g.Wait() //nolint:errcheck // no read returns an error: each script keeps its own
	out := map[string][]string{}
	for i, path := range paths {
		switch {
		case errors.Is(errs[i], fs.ErrNotExist):
			in.Log.Debug().Msgf("gitlab: the script %s isn't read: %v", path, errs[i])
		case errs[i] != nil:
			in.Log.Warn().Msgf("gitlab: the script %s isn't read, so what it runs isn't checked: %v", path, errs[i])
			in.Degraded.NotRead("the script "+path, reason(errs[i]))
		case len(data[i]) > maxScriptBytes:
			in.Log.Warn().Msgf("gitlab: the script %s is over %d KiB, so what it runs isn't checked", path, maxScriptBytes>>10)
		default:
			out[path] = capability.Read(string(data[i])).Commands
		}
	}
	return out
}

func scriptPaths(ci *model.Config) []string {
	var out []string
	for _, job := range ci.Jobs {
		if job.Trigger {
			continue
		}
		for _, s := range job.Scripts {
			out = append(out, capability.Read(s.Text).Paths...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
