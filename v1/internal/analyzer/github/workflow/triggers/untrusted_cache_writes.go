package triggers

import (
	"cmp"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

type cacheWritesInput struct {
	Jobs   []cacheJob          `json:"jobs"`
	Config cacheWritesSettings `json:"config"`
}

type cacheJob struct {
	Name      string         `json:"name"`
	File      string         `json:"file"`
	Workflow  string         `json:"workflow"`
	Qualified string         `json:"qualified"`
	CacheMode cacheModeInput `json:"cache_mode"`
	Events    []string       `json:"events"`
}

type cacheModeInput struct {
	Value     string   `json:"value"`
	Possible  []string `json:"possible"`
	Line      int      `json:"line"`
	Inherited bool     `json:"inherited"`
}

type cacheWritesSettings struct {
	ExemptWorkflows []string `json:"exempt_workflows"`
	ExemptJobs      []string `json:"exempt_jobs"`
}

func UntrustedCacheWrites(cfg configworkflow.UntrustedCacheWrites) check.Check {
	return check.New("untrusted_cache_writes", "github.workflow.triggers.untrusted_cache_writes", cfg, func(doc *document.Document) (any, error) {
		return cacheWritesInput{
			Jobs: cacheJobs(doc),
			Config: cacheWritesSettings{
				ExemptWorkflows: append([]string{}, cfg.ExemptWorkflows...),
				ExemptJobs:      append([]string{}, cfg.ExemptJobs...),
			},
		}, nil
	}).WithNeeds(need.Workflows, need.Imports)
}

func cacheJobs(doc *document.Document) []cacheJob {
	out := []cacheJob{}
	starts := doc.StartedBy()
	for _, w := range doc.AllWorkflows() {
		file, prefix := workflowName(w)
		for _, job := range w.Jobs {
			mode := cmp.Or(job.CacheMode, w.CacheMode)
			if mode == nil {
				continue
			}
			out = append(out, cacheJob{
				Name: job.ID, File: w.Plumber.Path, Workflow: file, Qualified: prefix + "/" + job.ID,
				CacheMode: cacheModeInput{Value: mode.Value, Possible: possibleModes(mode.Value), Line: mode.Line, Inherited: job.CacheMode == nil},
				Events:    events(starts[w.Plumber.Path]),
			})
		}
	}
	return out
}

func workflowName(w *model.Workflow) (file, prefix string) {
	if !w.Plumber.Reference.Own() {
		file = path.Base(w.Plumber.Reference.Path) + "@" + w.Plumber.Reference.Ref
		return file, file
	}
	file = path.Base(w.Plumber.Path)
	return file, strings.TrimSuffix(file, path.Ext(file))
}

func events(starts []*model.Workflow) []string {
	out := []string{}
	for _, w := range starts {
		out = append(out, w.StartEvents()...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

var (
	quoted      = regexp.MustCompile(`'((?:[^']|'')*)'`)
	readContext = regexp.MustCompile(`\b(github|env|vars|job|jobs|steps|runner|secrets|strategy|matrix|needs|inputs)\s*[.\[]`)
)

func possibleModes(value string) []string {
	out := []string{}
	switch {
	case len(expression.All(value)) == 0:
		return append(out, strings.TrimSpace(value))
	case readContext.MatchString(quoted.ReplaceAllString(value, "''")):
		return out
	}
	for _, q := range quoted.FindAllStringSubmatch(value, -1) {
		out = append(out, q[1])
	}
	return out
}
