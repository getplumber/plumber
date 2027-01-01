// Package document holds what the checks of the github analyzer read.
package document

import (
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

const RepositoryVariable = "GITHUB_REPOSITORY"

type Imports struct {
	Workflows []*model.Workflow
	Actions   []*model.Action
	Invalid   []InvalidFile
	Unread    int
	Own       map[string]*model.Workflow
}

type InvalidFile struct {
	Path string
	Err  error
}

func (f InvalidFile) String() string {
	return fmt.Sprintf("parse %s: %v", f.Path, f.Err)
}

type Step struct {
	model.Step

	Workflow *model.Workflow
	Job      model.Job
}

type Document struct {
	Workflows   []*model.Workflow `json:"workflows"`
	Imports     Imports           `json:"-"`
	Invalid     []InvalidFile     `json:"-"`
	Unread      []InvalidFile     `json:"-"`
	Environment map[string]string `json:"-"`
	Repository  string            `json:"-"`
	ImportData  ImportData        `json:"-"`
	Lockfile    *model.Lockfile   `json:"-"`

	DefaultBranch string          `json:"-"`
	Branches      []model.Branch  `json:"-"`
	Rulesets      []model.Ruleset `json:"-"`
	Tags          []string        `json:"-"`

	Environments   []model.Environment   `json:"-"`
	WorkflowStates []model.WorkflowState `json:"-"`

	Degraded *analyzer.Degraded `json:"-"`

	called called
	copied yamldoc.Copies

	referencesOnce sync.Once
	references     []Reference
	jobRunsOnce    sync.Once
	jobRuns        []JobRun
	callingJobs    []JobRun
	indexOnce      sync.Once
	index          map[string]*model.Action
	startsOnce     sync.Once
	starts         map[string][]*model.Workflow
	eventsOnce     sync.Once
	events         map[string][]string
	callersOnce    sync.Once
	callers        map[string][]Caller
}

func (d *Document) RepositoryPath() string {
	_, path, _ := strings.Cut(d.Repository, "/")
	return strings.ToLower(path)
}

type called struct {
	once    sync.Once
	actions []*model.Action
}

func (d *Document) AllWorkflows() []*model.Workflow {
	return slices.Concat(d.Workflows, d.Imports.Workflows)
}

func (d *Document) AllSteps() []Step {
	var out []Step
	add := func(w *model.Workflow) {
		for _, job := range w.Jobs {
			for _, step := range job.Steps {
				out = append(out, Step{Step: step, Workflow: w, Job: job})
			}
		}
	}
	for _, w := range d.AllWorkflows() {
		add(w)
	}
	for _, a := range d.Actions() {
		add(&model.Workflow{Plumber: a.Plumber, Jobs: []model.Job{{Steps: a.Runs.Steps}}})
	}
	return out
}

func (d *Document) Action(ref model.Reference) *model.Action {
	return d.actionsByKey()[ref.Key()]
}

func (d *Document) actionsByKey() map[string]*model.Action {
	d.indexOnce.Do(func() {
		d.index = map[string]*model.Action{}
		for _, a := range d.Actions() {
			d.index[a.Plumber.Reference.Key()] = a
		}
	})
	return d.index
}

func (d *Document) Admit(f model.File) error {
	copied := d.copied.Plus(f.Copied)
	if copied.TooMany() {
		return fmt.Errorf("with the files read before, %w", yamldoc.ErrTooManyCopies)
	}
	d.copied = copied
	return nil
}

func (d *Document) files() []*model.File {
	files := make([]*model.File, 0, len(d.Workflows)+len(d.Imports.Workflows)+len(d.Imports.Actions))
	for _, w := range d.AllWorkflows() {
		files = append(files, &w.Plumber)
	}
	for _, a := range d.Imports.Actions {
		files = append(files, &a.Plumber)
	}
	return files
}

func (d *Document) Problems() []string {
	var out []string
	for _, f := range d.files() {
		for _, p := range f.Problems {
			out = append(out, fmt.Sprintf("%s: %s", f.Path, p))
		}
	}
	for _, f := range slices.Concat(d.Invalid, d.Imports.Invalid) {
		out = append(out, f.String())
	}
	return out
}

func (d *Document) Chains() map[string][]string {
	chains := map[string][]string{}
	for _, f := range d.files() {
		if len(f.Chain) > 0 {
			chains[f.Path] = f.Chain
		}
	}
	return chains
}
