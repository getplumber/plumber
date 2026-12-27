package document

import (
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

type Facts struct {
	Repositories    map[string]model.Repository
	Revisions       map[string]Revision
	Vulnerabilities map[string][]model.SecurityVulnerability
	Tags            map[string]string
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
	Local      bool   `json:"local"`
	CommitSHA  bool   `json:"commit_sha"`
}

func (r Reference) named() Reference {
	owner, repo, dir, ref := model.SplitUses(r.Uses)
	target := model.Reference{Owner: owner, Repo: repo, Path: dir, Ref: ref}
	r.Ref, r.Local, r.CommitSHA = ref, model.IsLocal(r.Uses), model.IsCommitSHA(ref)
	if owner != "" && repo != "" {
		r.Name, r.Owner, r.Repository, r.Revision = model.FoldName(target.Name()), strings.ToLower(owner), target.Repository(), target.Revision()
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
	add := func(r Reference) {
		if r.Uses != "" && text.Spend(r.File, r.Uses, r.Job) {
			out = append(out, r.named())
		}
	}
	for _, w := range d.AllWorkflows() {
		for _, job := range w.Jobs {
			add(Reference{Uses: job.Uses, File: w.Path, Line: job.UsesLine, Job: job.ID, Workflow: true})
		}
	}
	for _, step := range d.AllSteps() {
		add(Reference{Uses: step.Uses, File: step.Workflow.Path, Line: step.Line, Job: step.Job.ID})
	}
	text.Report(d, "the references")
	return out
}
