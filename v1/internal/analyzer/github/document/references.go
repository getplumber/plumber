package document

import (
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

type ImportData struct {
	Repositories    map[string]model.Repository
	Revisions       map[string]Revision
	Vulnerabilities map[string][]model.SecurityVulnerability
	Categories      map[string][]string
	Tags            map[string]string
	Sources         map[string]*Source
	OwnSource       *Source
}

func TagKey(repository, sha string) string {
	return repository + "@" + strings.ToLower(sha)
}

type Revision struct {
	Tag     *Head            `json:"tag,omitempty"`
	Branch  *Head            `json:"branch,omitempty"`
	Object  *model.GitObject `json:"object,omitempty"`
	Release *model.Release   `json:"release,omitempty"`
}

type Head struct {
	Commit string `json:"commit"`
}

func NewRevision(r model.Revision) Revision {
	return Revision{Tag: headOf(r.Tag), Branch: headOf(r.Branch), Object: r.Object, Release: r.Release}
}

func headOf(ref *model.GitRef) *Head {
	if ref == nil {
		return nil
	}
	return &Head{Commit: ref.Target.Commit()}
}

type Reference struct {
	Uses     string `json:"uses"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Job      string `json:"job"`
	Workflow bool   `json:"workflow"`

	Name       string `json:"name"`
	Owner      string `json:"owner"`
	Repository string `json:"repository"`
	Ref        string `json:"ref"`
	Revision   string `json:"revision"`
	Key        string `json:"key"`
	Local      bool   `json:"local"`
	CommitSHA  bool   `json:"commit_sha"`
}

func (r Reference) named(from model.Reference) Reference {
	owner, repo, dir, ref := model.SplitUses(r.Uses)
	target := model.Reference{Owner: owner, Repo: repo, Path: dir, Ref: ref}
	r.Ref, r.Local, r.CommitSHA = ref, !model.NamesRepository(r.Uses), model.IsCommitSHA(ref)
	if owner != "" && repo != "" {
		r.Name, r.Owner = model.FoldName(target.Name()), strings.ToLower(owner)
		r.Repository, r.Revision = target.Repository(), target.Revision()
	}
	if imported, ok := model.ActionReference(r.Uses, from); ok && !r.Workflow {
		r.Key = imported.Key()
	}
	return r
}

func (d *Document) References() []Reference {
	d.referencesOnce.Do(func() { d.references = d.findReferences() })
	return d.references
}

func (d *Document) findReferences() []Reference {
	out := []Reference{}
	text := Budget{}
	add := func(r Reference, from model.Reference) {
		if r.Uses != "" && text.Spend(r.File, r.Uses, r.Job) {
			out = append(out, r.named(from))
		}
	}
	for _, w := range d.AllWorkflows() {
		for _, job := range w.Jobs {
			add(Reference{Uses: job.Uses, File: w.Plumber.Path, Line: job.Plumber.UsesLine, Job: job.ID, Workflow: true}, w.Plumber.Reference)
		}
	}
	for _, step := range d.AllSteps() {
		add(Reference{Uses: step.Uses, File: step.Workflow.Plumber.Path, Line: step.Plumber.Line, Job: step.Job.ID}, step.Workflow.Plumber.Reference)
	}
	text.Report(d, "the references")
	return out
}
